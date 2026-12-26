//! The deployment profile (G-8, D-59): whether this process runs with a message
//! broker (`full`) or without one (`minimal`, `AXIAM__AMQP__ENABLED=false`).
//!
//! A value type in layer 0 so that the REST health endpoint, the REST and gRPC
//! reactor-administration surfaces and the composition root all speak the same
//! two words, and so the list of what the minimal profile gives up is written
//! down once.
//!
//! And the deployment's operators (H-105, [`DeploymentOperators`]).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Which messaging profile the process was composed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentProfile {
    /// RabbitMQ is used: asynchronous authorization, external audit ingestion,
    /// reactors, cache invalidation across replicas, durable outbound queues.
    #[default]
    Full,
    /// No broker (`AXIAM__AMQP__ENABLED=false`). Single instance by definition;
    /// outbound delivery and mail run on in-process queues.
    Minimal,
}

/// What the minimal profile does not provide, as reported by `GET /health`
/// (`unavailable`) — the closed set the contract and the docs name.
pub const MINIMAL_PROFILE_UNAVAILABLE: [&str; 4] = [
    "reactors",
    "amqp_authz",
    "amqp_audit_ingestion",
    "decision_cache_broadcast",
];

impl DeploymentProfile {
    /// The wire name: `"full"` or `"minimal"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeploymentProfile::Full => "full",
            DeploymentProfile::Minimal => "minimal",
        }
    }

    /// Whether this is the broker-less profile.
    pub const fn is_minimal(self) -> bool {
        matches!(self, DeploymentProfile::Minimal)
    }

    /// The capabilities this profile does not provide: empty for `full`,
    /// [`MINIMAL_PROFILE_UNAVAILABLE`] for `minimal`.
    pub const fn unavailable(self) -> &'static [&'static str] {
        match self {
            DeploymentProfile::Full => &[],
            DeploymentProfile::Minimal => &MINIMAL_PROFILE_UNAVAILABLE,
        }
    }

    /// The sentence the reactor-administration surfaces answer with when a
    /// registration would be enabled in the minimal profile.
    pub const fn reactor_refusal_message() -> &'static str {
        "reactors are unavailable in the minimal profile (AXIAM__AMQP__ENABLED=false): \
         there is no broker to deliver interception events through, and an enabled \
         registration would apply its failure_policy to every dispatch — login.post_auth, \
         user.pre_create, user.pre_update and grant.pre_assign default to fail_closed, so \
         it would deny those operations for the tenant. Create or update the registration \
         with enabled: false, or run the full profile."
    }
}

/// The configuration variable behind [`DeploymentOperators`].
pub const DEPLOYMENT_OPERATORS_ENV: &str = "AXIAM__DEPLOYMENT_OPERATORS";

/// The user IDs the server configuration names as deployment operators
/// (H-105): the accounts that may act on the deployment as a whole, which is to
/// create an organization. The account created at bootstrap is one without
/// being listed.
///
/// Read from a list separated by commas, or a TOML array. An entry that is not
/// a user ID is an error, so a typo stops the start instead of dropping an
/// operator; a blank value is an empty list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "OperatorList")]
pub struct DeploymentOperators(Vec<Uuid>);

#[derive(Deserialize)]
#[serde(untagged)]
enum OperatorList {
    Text(String),
    Entries(Vec<String>),
}

impl DeploymentOperators {
    /// Whether the configuration names `user_id`.
    pub fn contains(&self, user_id: Uuid) -> bool {
        self.0.contains(&user_id)
    }

    /// The configured user IDs, in the order they were given.
    pub fn ids(&self) -> &[Uuid] {
        &self.0
    }
}

impl TryFrom<OperatorList> for DeploymentOperators {
    type Error = String;

    fn try_from(list: OperatorList) -> Result<Self, String> {
        match list {
            OperatorList::Text(text) if text.trim().is_empty() => Ok(Self::default()),
            OperatorList::Text(text) => parse_operators(text.split(',')),
            OperatorList::Entries(entries) => parse_operators(entries.iter().map(String::as_str)),
        }
    }
}

fn parse_operators<'a>(
    entries: impl Iterator<Item = &'a str>,
) -> Result<DeploymentOperators, String> {
    entries
        .map(|entry| match Uuid::parse_str(entry.trim()) {
            // The nil UUID is the system's own actor, never an account.
            Ok(id) if !id.is_nil() => Ok(id),
            _ => Err(format!(
                "{DEPLOYMENT_OPERATORS_ENV}: {entry:?} is not a user ID; it takes user IDs \
                 (UUIDs) separated by commas"
            )),
        })
        .collect::<Result<_, _>>()
        .map(DeploymentOperators)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0190b7a2-6f4e-7c1d-9a3b-5e8f2d4c6b7a";
    const B: &str = "0190b7a2-7a10-7f00-8c2d-1b2c3d4e5f60";

    fn operators(value: serde_json::Value) -> Result<DeploymentOperators, String> {
        serde_json::from_value(value).map_err(|e| e.to_string())
    }

    #[test]
    fn operators_are_a_list_of_user_ids() {
        let both = operators(format!(" {A} , {B}\n").into()).unwrap();
        assert_eq!(both.ids(), [A, B].map(|id| Uuid::parse_str(id).unwrap()));
        assert!(both.contains(Uuid::parse_str(B).unwrap()));
        assert!(!both.contains(Uuid::nil()));
        assert_eq!(operators(serde_json::json!([A, B])).unwrap(), both);
        // What Compose makes of `${UNSET:-}`.
        for blank in ["", "  "] {
            assert_eq!(operators(blank.into()).unwrap(), Default::default());
        }
    }

    #[test]
    fn an_operator_entry_that_is_no_user_id_is_an_error() {
        let nil = Uuid::nil().to_string();
        for wrong in [
            "admin".to_owned(),
            format!("{A},"),
            format!("{A},,{B}"),
            format!("{A} {B}"),
            format!("{A},admin@example.com"),
            nil,
        ] {
            let refused = operators(wrong.clone().into()).expect_err(&wrong);
            assert!(refused.contains(DEPLOYMENT_OPERATORS_ENV), "{refused}");
        }
        assert!(operators(serde_json::json!([A, "admin"])).is_err());
    }

    #[test]
    fn wire_names_are_pinned() {
        assert_eq!(DeploymentProfile::Full.as_str(), "full");
        assert_eq!(DeploymentProfile::Minimal.as_str(), "minimal");
        assert_eq!(
            serde_json::to_string(&DeploymentProfile::Minimal).unwrap(),
            "\"minimal\""
        );
        assert_eq!(DeploymentProfile::default(), DeploymentProfile::Full);
    }

    #[test]
    fn only_the_minimal_profile_reports_unavailable_features() {
        assert!(DeploymentProfile::Full.unavailable().is_empty());
        assert_eq!(
            DeploymentProfile::Minimal.unavailable(),
            [
                "reactors",
                "amqp_authz",
                "amqp_audit_ingestion",
                "decision_cache_broadcast"
            ]
        );
    }

    #[test]
    fn the_refusal_names_the_profile_and_the_fix() {
        let message = DeploymentProfile::reactor_refusal_message();
        assert!(message.contains("minimal profile"));
        assert!(message.contains("AXIAM__AMQP__ENABLED=false"));
        assert!(message.contains("enabled: false"));
    }
}
