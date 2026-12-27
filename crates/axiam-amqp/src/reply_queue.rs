//! Which `reply_to` an authorization request may name (H-034).
//!
//! The server publishes a decision with its own rights on the broker, so a
//! `reply_to` taken as it comes lets whoever may publish a request have the
//! server write into any queue of the vhost: another application's work queue,
//! another tenant's. [`ReplyQueues`] honours only
//!
//! 1. `amq.gen-…`, a queue the broker named, and `amq.rabbitmq.reply-to[.…]`,
//!    RabbitMQ direct reply-to. The broker alone makes names that begin
//!    `amq.`, so neither can be an application's own queue;
//! 2. what the operator listed in `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`.
//!
//! Any other request is decided as usual and answered on the shared
//! [`queues::AUTHZ_RESPONSE`] queue. It is not dropped: a dead letter would hide
//! the misconfiguration, and a requester that reads only its own queue times
//! out, which denies.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::warn;
use uuid::Uuid;

use crate::connection::queues;
use crate::error::AmqpError;

/// What the broker prefixes a queue with that it named itself.
const BROKER_NAMED: &str = "amq.gen-";
/// RabbitMQ direct reply-to; the broker appends `.` and a token on delivery.
const DIRECT_REPLY_TO: &str = "amq.rabbitmq.reply-to";
/// The longest part after one of the two that is taken for the broker's.
const MAX_BROKER_SUFFIX: usize = 200;
/// The names no entry of the operator's list may reach: the server's own
/// queues, and the broker's (rule 1 covers those that are honoured).
const RESERVED: [&str; 2] = ["axiam.", "amq."];
/// The shortest prefix an entry may put before its `*`.
const MIN_PREFIX_CHARS: usize = 4;

/// See [`refused_total`].
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// How many authorization requests named a `reply_to` that was not honoured,
/// so that their decision went to the shared queue.
///
/// A process-wide counter that nothing exports, as those of
/// [`crate::reactor::metrics`]. An operator sees the warning of
/// [`RefusalWarnings::record`].
pub fn refused_total() -> u64 {
    REFUSED.load(Ordering::Relaxed)
}

/// Where a decision goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyRoute<'a> {
    /// To the queue the request named.
    Requested(&'a str),
    /// To the shared queue: the request named none.
    Shared,
    /// To the shared queue: the request named this one, which is not honoured.
    Refused(&'a str),
}

impl<'a> ReplyRoute<'a> {
    /// The routing key on the default exchange.
    pub fn routing_key(self) -> &'a str {
        match self {
            Self::Requested(queue) => queue,
            Self::Shared | Self::Refused(_) => queues::AUTHZ_RESPONSE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Exact(String),
    Prefix(String),
}

/// The reply queues that are honoured. The default lists none of the
/// operator's: only what the broker named.
#[derive(Debug, Clone, Default)]
pub struct ReplyQueues {
    listed: Vec<Entry>,
}

impl ReplyQueues {
    /// Read `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`: names separated by commas, each
    /// exact or a prefix of at least four characters that ends in one `*`.
    /// Space around an entry and empty entries are ignored.
    ///
    /// # Errors
    ///
    /// [`AmqpError::Config`] for an entry with a character outside
    /// `[A-Za-z0-9_.:-]`, with a `*` that is not its last character, with a
    /// shorter prefix, or that begins with, or as a prefix would also match, a
    /// name beginning `axiam.` or `amq.`.
    pub fn parse(list: &str) -> Result<Self, AmqpError> {
        let listed = list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(parse_entry)
            .collect::<Result<_, _>>()?;
        Ok(Self { listed })
    }

    /// Where the decision for a request with this `reply_to` goes.
    pub fn route<'a>(&self, reply_to: Option<&'a str>) -> ReplyRoute<'a> {
        match reply_to {
            None | Some("") => ReplyRoute::Shared,
            Some(queue) if self.honours(queue) => ReplyRoute::Requested(queue),
            Some(queue) => ReplyRoute::Refused(queue),
        }
    }

    fn honours(&self, queue: &str) -> bool {
        if is_broker_made(queue) {
            return true;
        }
        // `parse` admits no entry that reaches a reserved name; this keeps it
        // so whatever the list holds (SR1-5).
        if RESERVED.iter().any(|reserved| queue.starts_with(reserved)) {
            return false;
        }
        self.listed.iter().any(|entry| match entry {
            Entry::Exact(name) => queue == name,
            Entry::Prefix(prefix) => queue.starts_with(prefix.as_str()),
        })
    }
}

fn parse_entry(entry: &str) -> Result<Entry, AmqpError> {
    let refuse = |why: &str| {
        Err(AmqpError::Config(format!(
            "AXIAM__AMQP__AUTHZ_REPLY_QUEUES: entry \"{}\" {why}",
            printable(entry)
        )))
    };
    let (name, is_prefix) = match entry.strip_suffix('*') {
        Some(prefix) => (prefix, true),
        None => (entry, false),
    };
    if name.contains('*') {
        return refuse("has a `*` that is not its last character");
    }
    if !name.chars().all(is_name_char) {
        return refuse("has a character outside A-Z a-z 0-9 _ . : -");
    }
    if RESERVED.iter().any(|reserved| {
        // `axia*` does not begin with `axiam.`, and matches every such name.
        name.starts_with(reserved) || (is_prefix && reserved.starts_with(name))
    }) {
        return refuse("reaches names beginning `axiam.` or `amq.`, which are reserved");
    }
    if is_prefix && name.len() < MIN_PREFIX_CHARS {
        return refuse("has fewer than 4 characters before its `*`");
    }
    Ok(if is_prefix {
        Entry::Prefix(name.to_owned())
    } else {
        Entry::Exact(name.to_owned())
    })
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-')
}

/// Whether only the broker can have made a queue of this name (rule 1).
fn is_broker_made(queue: &str) -> bool {
    fn is_token(token: &str, extra: &[u8]) -> bool {
        (1..=MAX_BROKER_SUFFIX).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    }
    if let Some(token) = queue.strip_prefix(BROKER_NAMED) {
        return is_token(token, b"_-");
    }
    match queue.strip_prefix(DIRECT_REPLY_TO) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('.')
            .is_some_and(|token| is_token(token, b"_.=+/-")),
        None => false,
    }
}

/// The first 64 characters of a name from outside, with every character that a
/// queue name does not usually hold escaped, for a log line.
fn printable(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().take(64) {
        if is_name_char(c) || c == '*' {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// One warning per tenant and minute about refused reply queues. Owned by the
/// consumer loop. Logged and not audited: a row per refused `reply_to` would be
/// noise that a requester can make at will (SR1-5).
#[derive(Debug, Default)]
pub struct RefusalWarnings {
    last: HashMap<Uuid, Instant>,
}

impl RefusalWarnings {
    const PERIOD: Duration = Duration::from_secs(60);
    /// Beyond this many tenants in one minute the counter alone says it.
    const MAX_TENANTS: usize = 1024;

    /// Count a refusal, and warn unless this tenant's last warning is less than
    /// a minute old.
    pub fn record(&mut self, tenant_id: Uuid, queue: &str) {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        if self.is_due(tenant_id, Instant::now()) {
            warn!(
                %tenant_id,
                reply_to = %printable(queue),
                "authz request names a reply queue that is not honoured; answering on \
                 axiam.authz.response. Let the broker name the reply queue, or list it in \
                 AXIAM__AMQP__AUTHZ_REPLY_QUEUES (H-034)"
            );
        }
    }

    fn is_due(&mut self, tenant_id: Uuid, now: Instant) -> bool {
        let recent = |at: &Instant| now.saturating_duration_since(*at) < Self::PERIOD;
        if self.last.get(&tenant_id).is_some_and(recent) {
            return false;
        }
        if self.last.len() >= Self::MAX_TENANTS {
            self.last.retain(|_, at| recent(at));
            if self.last.len() >= Self::MAX_TENANTS {
                return false;
            }
        }
        self.last.insert(tenant_id, now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_warning_is_due_once_per_tenant_and_minute() {
        let mut warnings = RefusalWarnings::default();
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
        let start = Instant::now();
        assert!(warnings.is_due(one, start));
        assert!(!warnings.is_due(one, start + Duration::from_secs(59)));
        assert!(warnings.is_due(other, start + Duration::from_secs(59)));
        assert!(warnings.is_due(one, start + Duration::from_secs(60)));
        assert!(!warnings.is_due(one, start + Duration::from_secs(61)));
    }

    /// The map cannot grow with the tenants a requester invents.
    #[test]
    fn the_warnings_are_bounded() {
        let mut warnings = RefusalWarnings::default();
        let start = Instant::now();
        for _ in 0..RefusalWarnings::MAX_TENANTS {
            assert!(warnings.is_due(Uuid::new_v4(), start));
        }
        assert!(!warnings.is_due(Uuid::new_v4(), start));
        assert_eq!(warnings.last.len(), RefusalWarnings::MAX_TENANTS);
        assert!(warnings.is_due(Uuid::new_v4(), start + RefusalWarnings::PERIOD));
        assert_eq!(warnings.last.len(), 1);
    }

    #[test]
    fn a_name_is_cut_and_escaped_for_the_log() {
        assert_eq!(printable("billing.replies"), "billing.replies");
        assert_eq!(
            printable("a\nb\u{1b}[c \u{e9}"),
            "a\\u{a}b\\u{1b}\\u{5b}c\\u{20}\\u{e9}"
        );
        assert_eq!(printable(&"x".repeat(300)), "x".repeat(64));
    }

    #[test]
    fn a_refusal_is_counted() {
        let before = refused_total();
        RefusalWarnings::default().record(Uuid::new_v4(), "billing");
        assert!(refused_total() > before);
    }
}
