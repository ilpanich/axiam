//! What the reactors are asked before an account is created (PC-1, H-153).
//!
//! [`user_pre_create`] is the `user.pre_create` hook of every creation path:
//! one payload and one reading of the answer. [`NewAccountGate`] is what a
//! sign-in that creates the account asks: `user.pre_create`, then
//! `login.post_auth` about the account as it would be stored. Both are asked
//! before the first write, so a refusal leaves nothing behind.

use std::collections::BTreeMap;

use axiam_core::error::AxiamResult;
use axiam_core::models::reactor::{
    ReactorGate, ReactorOutcome, SharedReactorGate, events as reactor_events, noop_reactor_gate,
};
use axiam_core::models::user::CreateUser;
use uuid::Uuid;

use crate::error::AuthError;
use crate::service::{LoginPostAuthExtra, federated_login_post_auth_verdict};

/// The metadata namespace a `user.pre_create` / `user.pre_update` patch may
/// write into, matching the registry's `metadata.` allow-list entry.
const METADATA_PREFIX: &str = "metadata.";

/// Why `user.pre_create` refused an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreCreateRefusal {
    /// A reactor's veto, with its own text.
    Vetoed(String),
    /// A step-up demand, which no creation path can honour.
    StepUp,
}

impl From<PreCreateRefusal> for AuthError {
    fn from(refusal: PreCreateRefusal) -> Self {
        Self::ReactorDenied {
            reason: match refusal {
                PreCreateRefusal::Vetoed(reason) => reason,
                PreCreateRefusal::StepUp => {
                    "reactor demanded step-up MFA on user.pre_create, which has none".into()
                }
            },
        }
    }
}

/// Apply an allow-listed `user.pre_*` patch.
///
/// `metadata` stays `None` when the patch touched no metadata key and none was
/// given. The caller decides what that means, because it differs between an
/// update ("leave it alone") and a creation.
pub fn apply_user_patch(
    patch: &BTreeMap<String, String>,
    username: &mut Option<String>,
    email: &mut Option<String>,
    metadata: &mut Option<serde_json::Value>,
) {
    for (key, value) in patch {
        match key.as_str() {
            "username" => *username = Some(value.clone()),
            "email" => *email = Some(value.clone()),
            other => {
                let Some(field) = other
                    .strip_prefix(METADATA_PREFIX)
                    .filter(|f| !f.is_empty())
                else {
                    // Unreachable: three checks upstream refuse it. Logged at
                    // ERROR rather than ignored, because reaching this line
                    // means one of them has a hole.
                    tracing::error!(
                        target: "axiam::reactor",
                        field = %other,
                        "a user patch field outside the allow-list reached the handler; \
                         dropping it"
                    );
                    continue;
                };
                let object =
                    metadata.get_or_insert_with(|| serde_json::Value::Object(Default::default()));
                if !object.is_object() {
                    // The request supplied a non-object `metadata`. The patch
                    // namespace is defined in terms of object keys, so replace
                    // rather than guess at a merge.
                    *object = serde_json::Value::Object(Default::default());
                }
                if let Some(map) = object.as_object_mut() {
                    map.insert(field.to_string(), serde_json::Value::String(value.clone()));
                }
            }
        }
    }
}

/// Run `user.pre_create`, applying any allow-listed mutation to the account
/// that is about to be created.
pub async fn user_pre_create(
    gate: &SharedReactorGate,
    tenant_id: Uuid,
    username: &mut String,
    email: &mut String,
    metadata: &mut Option<serde_json::Value>,
) -> Result<(), PreCreateRefusal> {
    let outcome = gate
        .intercept(
            tenant_id,
            reactor_events::USER_PRE_CREATE,
            serde_json::json!({
                // Never the password (§22.3): a reactor validates a profile,
                // it is not handed a credential.
                "username": username,
                "email": email,
                "metadata": metadata,
                "tenant_id": tenant_id,
            }),
        )
        .await;
    match outcome {
        ReactorOutcome::Allow => Ok(()),
        ReactorOutcome::Deny { reason } => Err(PreCreateRefusal::Vetoed(reason)),
        ReactorOutcome::Mutate { patch } => {
            let (mut new_username, mut new_email) = (None, None);
            apply_user_patch(&patch, &mut new_username, &mut new_email, metadata);
            if let Some(new_username) = new_username {
                *username = new_username;
            }
            if let Some(new_email) = new_email {
                *email = new_email;
            }
            Ok(())
        }
        ReactorOutcome::RequireMfa => Err(PreCreateRefusal::StepUp),
    }
}

/// The two questions a sign-in asks about the account it is about to create,
/// with what they need to know about the sign-in itself.
///
/// For the paths with no step-up branch (the federated ones): a `require_mfa`
/// answer of either event is a refusal.
pub struct NewAccountGate {
    reactors: SharedReactorGate,
    org_id: Uuid,
    ip_address: Option<String>,
    user_agent: Option<String>,
    extra: LoginPostAuthExtra,
}

impl NewAccountGate {
    /// The gate of one sign-in. `org_id`, `ip_address` and `user_agent` are
    /// what the door puts in its `login.post_auth` payload.
    #[must_use]
    pub fn new(
        reactors: SharedReactorGate,
        org_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> Self {
        Self {
            reactors,
            org_id,
            ip_address,
            user_agent,
            extra: LoginPostAuthExtra::default(),
        }
    }

    /// Tell `login.post_auth` the end user's address as the calling backend of
    /// a token exchange named it (H-149).
    #[must_use]
    pub fn with_client_ip_unverified(mut self, ip: Option<String>) -> Self {
        self.extra.client_ip_unverified = ip;
        self
    }

    /// A gate that asks nobody, for a caller with no reactor subsystem.
    #[must_use]
    pub fn open() -> Self {
        Self::new(noop_reactor_gate(), Uuid::nil(), None, None)
    }

    /// Ask both events about the account `user_id` would get. A mutation is
    /// applied to `account`, and `login.post_auth` is told the result.
    ///
    /// # Errors
    ///
    /// The refusal of every reactor-refused sign-in
    /// ([`AuthError::ReactorDenied`]). The caller writes nothing then.
    pub async fn ask(&self, user_id: Uuid, account: &mut CreateUser) -> AxiamResult<()> {
        user_pre_create(
            &self.reactors,
            account.tenant_id,
            &mut account.username,
            &mut account.email,
            &mut account.metadata,
        )
        .await
        .map_err(|refusal| {
            tracing::info!(
                target: "axiam::reactor",
                tenant_id = %account.tenant_id,
                "a first sign-in was refused by a reactor on user.pre_create"
            );
            AuthError::from(refusal)
        })?;
        federated_login_post_auth_verdict(
            &self.reactors,
            account.tenant_id,
            self.org_id,
            user_id,
            &account.username,
            // It has no factor before it exists.
            false,
            self.ip_address.as_deref(),
            self.user_agent.as_deref(),
            &self.extra,
        )
        .await
    }
}
