//! How many reactor questions one account may have open at a time (H-152,
//! S5 review B1).
//!
//! A reactor may take seconds to answer, and the gate holds one of the
//! tenant's places (`max_in_flight_per_tenant`) for as long as it does. A
//! refresh token stays valid while its question is open, and after a veto, so
//! without a bound one account could hold every place of its tenant and have
//! the questions about everybody else's sign-in left unanswered.
//!
//! The bound is this process's: each replica counts its own.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use uuid::Uuid;

/// The questions of one [`Purpose`] about one account that may be open at a
/// time.
pub const MAX_OPEN_QUESTIONS_PER_ACCOUNT: usize = 4;

/// The requests that may wait for the one that asks about the same refresh
/// token: a few tabs of a browser. One more is refused at once.
pub const MAX_WAITING_PER_REFRESH_TOKEN: usize = 4;

/// An account that keeps being refused is logged once in this time.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// What a question is about. The two are counted apart, so that whoever holds
/// a refresh token cannot take the places of the account's sign-ins, nor
/// whoever knows its password those of its refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Purpose {
    SignIn,
    Refresh,
}

type Account = (Uuid, Uuid, Purpose);
type RefreshToken = (Uuid, String);

/// The open questions of this process, shared by every clone.
#[derive(Clone, Default)]
pub(crate) struct OpenQuestions {
    accounts: Arc<Mutex<HashMap<Account, usize>>>,
    /// When an account was last logged as over its limit.
    logged: Arc<Mutex<HashMap<Account, Instant>>>,
    /// Who asks about a refresh token now. `true` tells the waiting requests
    /// that the refresh was refused; a sender dropped without it, that the
    /// request ended and the token's state decides.
    refresh_tokens: Arc<Mutex<HashMap<RefreshToken, watch::Sender<bool>>>>,
}

/// A place taken. Dropping it, with a caller that went away for one, gives it
/// back.
pub(crate) struct Place(Box<dyn FnMut() + Send>);

impl Drop for Place {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// What a request with a refresh token does about its question.
pub(crate) enum Turn {
    /// It asks.
    Asks(TokenPlace),
    /// Another request with the token asks already: wait for it.
    Waits(Waiting),
    /// [`MAX_WAITING_PER_REFRESH_TOKEN`] requests wait already.
    Full,
}

/// The place of the one request that asks about a refresh token, held until
/// its refresh is over. Dropping it wakes the waiting ones.
pub(crate) struct TokenPlace {
    key: RefreshToken,
    refresh_tokens: Arc<Mutex<HashMap<RefreshToken, watch::Sender<bool>>>>,
}

impl TokenPlace {
    /// The refresh was refused: so are the requests that wait for it, without
    /// asking again.
    pub(crate) fn refuse_waiting(self) {
        if let Some(asks) = lock(&self.refresh_tokens).get(&self.key) {
            asks.send_replace(true);
        }
    }
}

impl Drop for TokenPlace {
    fn drop(&mut self) {
        lock(&self.refresh_tokens).remove(&self.key);
    }
}

/// A request that waits for another one with the same refresh token. Dropping
/// it, with a caller that went away for one, makes room for another.
pub(crate) struct Waiting(watch::Receiver<bool>);

impl Waiting {
    /// Whether the other request was refused; `false` when it ended in any
    /// other way, given up included.
    pub(crate) async fn other_was_refused(mut self) -> bool {
        self.0.wait_for(|refused| *refused).await.is_ok()
    }
}

impl OpenQuestions {
    /// A place for one more question about the account, or `None` when it has
    /// [`MAX_OPEN_QUESTIONS_PER_ACCOUNT`] open for this purpose.
    pub(crate) fn for_account(
        &self,
        tenant_id: Uuid,
        account_id: Uuid,
        purpose: Purpose,
    ) -> Option<Place> {
        let key = (tenant_id, account_id, purpose);
        let taken = {
            let mut accounts = lock(&self.accounts);
            let open = accounts.entry(key).or_default();
            let free = *open < MAX_OPEN_QUESTIONS_PER_ACCOUNT;
            if free {
                *open += 1;
            }
            free
        };
        if !taken {
            if self.is_worth_logging(key, Instant::now()) {
                tracing::info!(
                    target: "axiam::reactor",
                    %tenant_id,
                    %account_id,
                    ?purpose,
                    limit = MAX_OPEN_QUESTIONS_PER_ACCOUNT,
                    "the account has too many reactor questions open; refusing without asking \
                     (logged once a minute)"
                );
            }
            return None;
        }
        let shared = Arc::clone(&self.accounts);
        Some(Place(Box::new(move || give_back(&shared, &key))))
    }

    /// Whether the account was not logged within [`LOG_INTERVAL`].
    fn is_worth_logging(&self, key: Account, now: Instant) -> bool {
        let mut logged = lock(&self.logged);
        if logged
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < LOG_INTERVAL)
        {
            return false;
        }
        logged.retain(|_, at| now.duration_since(*at) < LOG_INTERVAL);
        logged.insert(key, now);
        true
    }

    /// The turn of a request with this refresh token: the first one asks, and a
    /// few others wait for it.
    pub(crate) fn for_refresh_token(&self, tenant_id: Uuid, token_hash: &str) -> Turn {
        let key = (tenant_id, token_hash.to_owned());
        let mut refresh_tokens = lock(&self.refresh_tokens);
        if let Some(asks) = refresh_tokens.get(&key) {
            return if asks.receiver_count() < MAX_WAITING_PER_REFRESH_TOKEN {
                Turn::Waits(Waiting(asks.subscribe()))
            } else {
                Turn::Full
            };
        }
        refresh_tokens.insert(key.clone(), watch::Sender::new(false));
        Turn::Asks(TokenPlace {
            key,
            refresh_tokens: Arc::clone(&self.refresh_tokens),
        })
    }
}

/// One question less; an account with none has no entry.
fn give_back<K: Eq + Hash>(open: &Mutex<HashMap<K, usize>>, key: &K) {
    let mut open = lock(open);
    if let Some(count) = open.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            open.remove(key);
        }
    }
}

/// Nothing panics while holding one of the locks, and a count is right after every
/// statement.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_counted_per_account_and_given_back() {
        let questions = OpenQuestions::default();
        let (tenant, account) = (Uuid::new_v4(), Uuid::new_v4());
        let place = |tenant, account, purpose| questions.for_account(tenant, account, purpose);
        let mut places: Vec<_> = (0..MAX_OPEN_QUESTIONS_PER_ACCOUNT)
            .map(|_| place(tenant, account, Purpose::SignIn).expect("a place"))
            .collect();
        assert!(place(tenant, account, Purpose::SignIn).is_none());
        assert!(place(tenant, account, Purpose::Refresh).is_some());
        assert!(place(tenant, Uuid::new_v4(), Purpose::SignIn).is_some());
        assert!(place(Uuid::new_v4(), account, Purpose::SignIn).is_some());

        places.pop();
        assert!(place(tenant, account, Purpose::SignIn).is_some());
        places.clear();
        assert!(
            questions.accounts.lock().unwrap().is_empty(),
            "no leftovers"
        );
    }

    #[test]
    fn an_account_over_its_limit_is_logged_once_a_minute() {
        let questions = OpenQuestions::default();
        let account = |n| (Uuid::from_u128(n), Uuid::nil(), Purpose::Refresh);
        let start = Instant::now();
        assert!(questions.is_worth_logging(account(1), start));
        assert!(!questions.is_worth_logging(account(1), start));
        assert!(questions.is_worth_logging(account(2), start));
        assert!(questions.is_worth_logging(account(1), start + LOG_INTERVAL));
        assert_eq!(
            questions.logged.lock().unwrap().len(),
            1,
            "the old one went"
        );
    }

    #[tokio::test]
    async fn one_request_asks_about_a_refresh_token_and_a_few_wait() {
        let questions = OpenQuestions::default();
        let tenant = Uuid::new_v4();
        let turn = |token| questions.for_refresh_token(tenant, token);
        let asks = |token| match turn(token) {
            Turn::Asks(place) => place,
            _ => panic!("not the first"),
        };
        let waits = |token| match turn(token) {
            Turn::Waits(waiting) => waiting,
            _ => panic!("does not wait"),
        };

        let place = asks("a");
        let _ = asks("b");
        let mut waiting: Vec<_> = (0..MAX_WAITING_PER_REFRESH_TOKEN)
            .map(|_| waits("a"))
            .collect();
        assert!(matches!(turn("a"), Turn::Full));
        waiting.pop();
        waiting.push(waits("a"));

        drop(place);
        // The next one asks, whatever becomes of those that waited.
        let place = asks("a");
        for waiting in waiting {
            assert!(!waiting.other_was_refused().await);
        }
        let waiting = waits("a");
        place.refuse_waiting();
        assert!(waiting.other_was_refused().await);
        assert!(questions.refresh_tokens.lock().unwrap().is_empty());
    }
}
