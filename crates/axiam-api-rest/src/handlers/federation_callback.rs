//! Which provider an authorization response came from (F-09, T-65).
//!
//! A hostile provider A can send the browser on to another provider B with its
//! own sign-in's `state`. B's code then comes back to AXIAM, and redeeming it
//! where `state` says hands it to A (the mix-up attack, RFC 9700 §4.4).
//!
//! Every completion that redeems a code therefore calls
//! [`check_provider_answer`] first. It compares the callback URL the browser
//! came back to, and the `iss` parameter of the response (RFC 9207), with the
//! provider of the stored state row. It reads the row and does not consume it:
//! an answer of another provider does not end the sign-in the row stands for.
//!
//! The URL a provider is sent is decided in
//! [`super::federation_login::idp_redirect_uri_for`]. A row binds its callback
//! URL if the URI it stored ends in the provider's id; otherwise the sign-in
//! was sent to the shared URL, and only `iss` can tell.

use actix_web::HttpRequest;
use axiam_core::error::AxiamError;
use axiam_core::models::audit::{ActorType, AuditOutcome, CreateAuditLogEntry};
use axiam_core::models::federation::{FederationConfig, FederationProtocol};
use axiam_core::repository::{
    AuditLogRepository, FederationLoginState, FederationLoginStateRepository,
    LOGIN_STATE_LINK_STEP_UP,
};
use surrealdb::Connection;
use uuid::Uuid;

use super::federation_login::{
    oidc_service, origin_of, resolve_config_for_login, workspace_for_tenant,
};
use crate::error::AxiamApiError;
use crate::extractors::client_info::client_ip;
use crate::state::AppState;

/// Audit action: an authorization response did not come from the provider its
/// `state` was made for. Nothing was redeemed.
pub const AUDIT_CALLBACK_REFUSED: &str = "federation.callback_refused";

/// What a response says about the provider it came from.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProviderAnswer<'a> {
    /// The id at the end of the callback URL the browser came back to.
    pub callback_config_id: Option<Uuid>,
    /// The `iss` parameter.
    pub iss: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mismatch {
    /// The callback URL of another provider.
    CallbackUrl,
    /// The shared callback URL, where this sign-in was not sent.
    SharedUrl,
    /// The `iss` of another provider.
    Issuer,
    /// No `iss`, from a provider that says it always sends one.
    IssuerMissing,
}

impl Mismatch {
    fn reason(self) -> &'static str {
        match self {
            Self::CallbackUrl => "another_callback_url",
            Self::SharedUrl => "shared_callback_url",
            Self::Issuer => "another_issuer",
            Self::IssuerMissing => "issuer_missing",
        }
    }
}

/// A refused response. Its error is a `401` for a mismatch.
pub(crate) struct AnswerRefused {
    error: AxiamApiError,
    /// Where the form returns send the browser with [`Self::code`].
    pub redirect_uri: Option<String>,
    pub code: &'static str,
}

impl From<AxiamApiError> for AnswerRefused {
    fn from(error: AxiamApiError) -> Self {
        Self {
            error,
            redirect_uri: None,
            code: "provider_error",
        }
    }
}

impl From<AxiamError> for AnswerRefused {
    fn from(error: AxiamError) -> Self {
        AxiamApiError(error).into()
    }
}

impl From<AnswerRefused> for AxiamApiError {
    fn from(refused: AnswerRefused) -> Self {
        refused.error
    }
}

/// Refuse a response that did not come from the provider of its `state`,
/// before the state is consumed and before any request to a token endpoint.
///
/// An unknown or expired `state` passes: the completion that follows finds no
/// row to consume either, and answers that as it always has.
pub(crate) async fn check_provider_answer<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    state_value: &str,
    answer: ProviderAnswer<'_>,
) -> Result<(), AnswerRefused> {
    let Some(row) = state
        .federation
        .federation_login_state_repo
        .find_by_state(state_value)
        .await?
    else {
        return Ok(());
    };
    let bound = binds_callback_url(&row);
    let mut mismatch = callback_url_mismatch(&row, answer.callback_config_id);
    if mismatch.is_none() {
        let workspace = workspace_for_tenant(state, row.tenant_id).await?;
        let config = resolve_config_for_login(state, workspace, row.federation_config_id)
            .await?
            .config;
        mismatch = match config.protocol {
            FederationProtocol::OidcConnect => {
                let url = config.metadata_url.as_deref().unwrap_or_default();
                let discovery =
                    oidc_service(state)?
                        .discover(url)
                        .await
                        .map_err(|e| AnswerRefused {
                            redirect_uri: Some(row.redirect_uri.clone()),
                            ..AxiamError::from(e).into()
                        })?;
                oidc_issuer_mismatch(
                    &discovery.issuer,
                    discovery.authorization_response_iss_parameter_supported,
                    &config.allowed_issuer_tenants,
                    answer.iss,
                )
            }
            FederationProtocol::OAuth2 if !bound => oauth2_issuer_mismatch(&config, answer.iss),
            // A plain OAuth2 provider has no issuer on record to compare; its
            // own callback URL has identified it. A SAML row redeems no code.
            _ => None,
        };
    }
    let Some(mismatch) = mismatch else {
        return Ok(());
    };
    audit_refusal(state, http_req, &row, mismatch, answer).await;
    // A link never ends at a form return, which answers it as an unknown state.
    let returns_by_form =
        row.link_user_id.is_none() || row.purpose.as_deref() == Some(LOGIN_STATE_LINK_STEP_UP);
    Err(AnswerRefused {
        error: AxiamApiError(AxiamError::AuthenticationFailed {
            reason: "the answer did not come from the provider this sign-in was started at".into(),
        }),
        redirect_uri: returns_by_form.then_some(row.redirect_uri),
        code: "provider_mismatch",
    })
}

/// Whether the sign-in was sent to a callback URL only its provider has.
fn binds_callback_url(row: &FederationLoginState) -> bool {
    row.idp_redirect_uri
        .as_deref()
        .and_then(|sent| url::Url::parse(sent).ok())
        .is_some_and(|sent| ends_in(&sent, row.federation_config_id))
}

/// Whether the last path segment of `url` is this id.
pub(crate) fn ends_in(url: &url::Url, id: Uuid) -> bool {
    url.path()
        .rsplit('/')
        .next()
        .is_some_and(|last| last == id.to_string())
}

fn callback_url_mismatch(row: &FederationLoginState, came_to: Option<Uuid>) -> Option<Mismatch> {
    match came_to {
        Some(id) if id == row.federation_config_id => None,
        Some(_) => Some(Mismatch::CallbackUrl),
        None => binds_callback_url(row).then_some(Mismatch::SharedUrl),
    }
}

fn oidc_issuer_mismatch(
    issuer: &str,
    always_sent: bool,
    allowed_tenants: &[String],
    presented: Option<&str>,
) -> Option<Mismatch> {
    match presented {
        Some(iss) => {
            (!axiam_federation::issuer::response_issuer_matches(issuer, iss, allowed_tenants))
                .then_some(Mismatch::Issuer)
        }
        None => always_sent.then_some(Mismatch::IssuerMissing),
    }
}

/// On the shared URL, an `iss` of a plain OAuth2 provider has to be on the
/// origin of its authorization endpoint, the only name AXIAM has for it.
fn oauth2_issuer_mismatch(config: &FederationConfig, presented: Option<&str>) -> Option<Mismatch> {
    let iss = presented?;
    let expected = config.authorization_endpoint.as_deref().and_then(origin_of);
    (expected.is_none() || origin_of(iss) != expected).then_some(Mismatch::Issuer)
}

/// Neither `state` nor the code is recorded, and of the presented `iss`, which
/// anybody can write, only the origin.
async fn audit_refusal<C: Connection + Clone>(
    state: &AppState<C>,
    http_req: &HttpRequest,
    row: &FederationLoginState,
    mismatch: Mismatch,
    answer: ProviderAnswer<'_>,
) {
    let (actor_id, actor_type) = match row.link_user_id {
        Some(user) => (user, ActorType::User),
        None => (Uuid::nil(), ActorType::System),
    };
    let iss_origin = answer
        .iss
        .and_then(origin_of)
        .filter(|origin| origin.len() <= 255);
    if let Err(error) = state
        .audit_repo
        .append(CreateAuditLogEntry {
            tenant_id: row.tenant_id,
            actor_id,
            actor_type,
            action: AUDIT_CALLBACK_REFUSED.to_owned(),
            resource_id: Some(row.federation_config_id),
            outcome: AuditOutcome::Failure,
            ip_address: client_ip(http_req),
            metadata: Some(serde_json::json!({
                "federation_config_id": row.federation_config_id,
                "reason": mismatch.reason(),
                "callback_config_id": answer.callback_config_id,
                "iss_origin": iss_origin,
            })),
            organization_id: None,
        })
        .await
    {
        tracing::error!(tenant_id = %row.tenant_id, %error, "callback refusal: audit row not written");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_is_required_only_where_it_is_announced() {
        let own = "https://idp.example";
        let check = |always, iss| oidc_issuer_mismatch(own, always, &[], iss);
        assert_eq!(check(false, None), None);
        assert_eq!(check(true, None), Some(Mismatch::IssuerMissing));
        for always in [false, true] {
            assert_eq!(check(always, Some(own)), None);
            assert_eq!(check(always, Some("")), Some(Mismatch::Issuer));
            assert_eq!(
                check(always, Some("https://idp.example/")),
                Some(Mismatch::Issuer)
            );
        }
    }

    #[test]
    fn only_the_last_segment_of_the_path_names_the_provider() {
        let id = Uuid::new_v4();
        let ends = |url: String| ends_in(&url::Url::parse(&url).unwrap(), id);
        assert!(ends(format!("https://a.example/cb/{id}")));
        assert!(ends(format!("https://a.example/cb/{id}?x=1")));
        assert!(!ends(format!("https://a.example/cb/{id}/more")));
        assert!(!ends(format!("https://a.example/cb?id=/{id}")));
        assert!(!ends(format!("https://a.example/cb/x{id}")));
    }
}
