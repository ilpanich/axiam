//! SCIM `/Users` resource (RFC 7643 §4.1, RFC 7644 §3.2-3.6).
//!
//! Maps onto the EXISTING `UserRepository` (B4) — no parallel storage.
//! AXIAM's `User` model has no `externalId`/`name.*` columns, so those live
//! inside the existing generic `metadata` JSON column under a `"scim"`
//! sub-key (see [`crate::scim_metadata`]); everything else (`userName` <->
//! `username`, `active` <-> `status == Active`, `emails[primary]` <->
//! `email`) is a direct field mapping.
//!
//! # `phoneNumbers` and `addresses` (X7 G8 / W7)
//!
//! Both were dropped on the floor until W7 — parsed by nobody, stored nowhere,
//! and absent from every response. They now map onto real columns
//! (`user.phone_number`, `user.address`), and the mapping is a rename rather
//! than a translation because RFC 7643 §4.1.2's address members and OIDC
//! Core §5.1.1's are the same six fields.
//!
//! **AXIAM keeps one of each.** OIDC Core §5.1 defines one `phone_number`
//! claim and one `address` claim, so a multi-valued attribute would be storage
//! with nothing to release it through; the entry marked `primary` wins, else
//! the first, which is the rule `emails` already follows. `type` (`"work"`,
//! `"home"`) is accepted and not stored, for the reason Art. 5(1)(c) gives:
//! it is personal data nothing in this system reads.
//!
//! Provisioning them does **not** release them. What reaches a relying party
//! is decided four gates later, at UserInfo, by the tenant switch, the
//! client's registered scopes, the request's scopes and the subject's consent
//! record — see `axiam_oauth2::sensitive`. An identity provider pushing a
//! postal address is populating a profile, not authorising a disclosure.
//!
//! Every handler here mirrors the native `POST/GET/PUT/DELETE
//! /api/v1/users` handlers (`axiam_api_rest::handlers::users`) for the parts
//! B4 requires parity on: same `create_with_consent` GDPR path, the same
//! `emit_webhook` event names (`user.created`/`user.updated`/
//! `user.deleted`), and the same D7 `invalidate_subject` cache flush on a
//! status-narrowing update.
//!
//! # ETag (optional-v2)
//!
//! Not implemented. `ServiceProviderConfig` advertises `etag.supported:
//! false`. Emitting a weak ETag (`W/"<updated_at millis>"`) on every
//! response, and honoring `If-Match` on PUT/PATCH/DELETE, is cheap enough to
//! be a reasonable follow-on — it just wasn't judged in-scope for B4's
//! "implement if cheap, otherwise leave a documented TODO."

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, web};
use axiam_api_rest::handlers::users::{changed_names, check_new_password, refuse_taken_names};
use axiam_core::error::{AxiamError, AxiamResult};
use axiam_core::models::audit::ActorType;
use axiam_core::models::email_address::{EmailSource, validate_email_format};
use axiam_core::models::notification_rule::NotificationEventType;
use axiam_core::models::password_history::CreatePasswordHistoryEntry;
use axiam_core::models::user::{
    Address, CreateUser, ReplacedAddress, UpdateUser, User, UserStatus,
};
use axiam_core::repository::{AccountLockReportRepository, Pagination, UserRepository};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use surrealdb::Connection;
use uuid::Uuid;

use axiam_api_rest::authz::AuthzData;
use axiam_api_rest::extractors::body::DeferredJson;
use axiam_api_rest::extractors::client_info::{client_ip, user_agent};
use axiam_api_rest::handlers::account_lock_reports::{
    AddressChangedBy, announce_enabled, notify_previous_address,
};
use axiam_api_rest::handlers::password_notice::{PasswordChangedBy, mail_password_changed};
use axiam_api_rest::read_or_return;
use axiam_api_rest::ssf_emitter::{
    ChangeType, CredentialDetail, CredentialType, InitiatingEntity, SsfSubject, with_cause,
};
use axiam_api_rest::state::AppState;

use crate::auth::{ScimPrincipal, require_scim_provision};
use crate::error::ScimError;
use crate::groups::attribute_token_write;
use crate::patch::{PatchRequest, UserPatchDelta, parse_user_patch};
use crate::schema::{SCIM_LIST_RESPONSE_SCHEMA, USER_SCHEMA};
use crate::scim_metadata;
use axiam_audit::raise_notification;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ScimNameInput {
    #[serde(default)]
    pub formatted: Option<String>,
    #[serde(rename = "givenName", default)]
    pub given_name: Option<String>,
    #[serde(rename = "familyName", default)]
    pub family_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ScimEmailInput {
    pub value: String,
    #[serde(default)]
    pub primary: Option<bool>,
}

/// RFC 7643 §4.1.2 `phoneNumbers` entry (X7 G8 / W7).
///
/// `type` is accepted and **not stored**. AXIAM holds one telephone number,
/// because OIDC Core §5.1 defines one `phone_number` claim, and keeping a
/// `"work"`/`"mobile"` label for a value whose label nothing reads would be
/// storing personal data with no purpose — which is exactly what Art. 5(1)(c)
/// asks a controller not to do. Accepted rather than refused because every
/// identity provider sends it and refusing would fail the provisioning run.
#[derive(Debug, Deserialize)]
pub struct ScimPhoneInput {
    pub value: String,
    #[serde(default)]
    pub primary: Option<bool>,
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
}

/// RFC 7643 §4.1.2 `addresses` entry (X7 G8 / W7).
///
/// The five components plus `formatted` map one-to-one onto OIDC Core §5.1.1,
/// which is why this mapping needed no translation table: SCIM's
/// `streetAddress`/`locality`/`region`/`postalCode`/`country` and the OIDC
/// members of the same names are the same fields, and RFC 7643 §4.1.2 says so.
#[derive(Debug, Deserialize)]
pub struct ScimAddressInput {
    #[serde(default)]
    pub formatted: Option<String>,
    #[serde(default, rename = "streetAddress")]
    pub street_address: Option<String>,
    #[serde(default)]
    pub locality: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default, rename = "postalCode")]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub primary: Option<bool>,
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
}

fn default_active() -> bool {
    true
}

/// Body shape for both `POST /Users` (create) and `PUT /Users/{id}`
/// (full replace) — RFC 7644 §3.3/§3.5.1 use the same resource
/// representation for both.
#[derive(Deserialize)]
pub struct ScimUserWrite {
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "externalId", default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub name: Option<ScimNameInput>,
    #[serde(default)]
    pub emails: Vec<ScimEmailInput>,
    /// X7 G8 / W7. Absent and empty mean different things on `PUT`: absent is
    /// "the provisioning client does not manage this attribute", empty is
    /// "this user has none". Both are `Vec` here because RFC 7644 §3.5.1
    /// defines `PUT` as a replace of the whole resource, so an attribute the
    /// client omits *is* being set to nothing — and a provisioning run that
    /// stops sending a telephone number is a run that means to remove it.
    #[serde(default, rename = "phoneNumbers")]
    pub phone_numbers: Vec<ScimPhoneInput>,
    #[serde(default)]
    pub addresses: Vec<ScimAddressInput>,
    #[serde(default = "default_active")]
    pub active: bool,
    /// Optional. Okta/Entra do not reliably send a real credential over
    /// SCIM push (provisioned users typically authenticate via SSO/
    /// federation, not a local password) — when absent, [`create`] generates
    /// a random one server-side; it is never returned.
    #[serde(default)]
    pub password: Option<String>,
}
axiam_core::redacted_debug!(ScimUserWrite);

fn primary_email(emails: &[ScimEmailInput]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary == Some(true))
        .or_else(|| emails.first())
        .map(|e| e.value.clone())
}

/// The one telephone number AXIAM keeps: the entry marked primary, else the
/// first. The same rule [`primary_email`] uses, deliberately — a provisioning
/// client that learns how AXIAM picks an email should not have to learn a
/// second rule for a telephone number.
///
/// A blank `value` selects nothing rather than storing an empty string: an
/// empty telephone number is an absent one, and storing it would make
/// `phone_number_verified: false` appear for a claim with no value.
fn primary_phone(phones: &[ScimPhoneInput]) -> Option<String> {
    phones
        .iter()
        .find(|p| p.primary == Some(true))
        .or_else(|| phones.first())
        .map(|p| p.value.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// The one address AXIAM keeps, chosen by the same rule, and dropped when
/// every member of it is blank.
fn primary_address(addresses: &[ScimAddressInput]) -> Option<Address> {
    let chosen = addresses
        .iter()
        .find(|a| a.primary == Some(true))
        .or_else(|| addresses.first())?;
    let trim = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let address = Address {
        formatted: trim(&chosen.formatted),
        street_address: trim(&chosen.street_address),
        locality: trim(&chosen.locality),
        region: trim(&chosen.region),
        postal_code: trim(&chosen.postal_code),
        country: trim(&chosen.country),
    };
    (!address.is_empty()).then_some(address)
}

#[derive(Debug, Serialize)]
pub struct ScimName {
    #[serde(skip_serializing_if = "Option::is_none")]
    formatted: Option<String>,
    #[serde(rename = "givenName", skip_serializing_if = "Option::is_none")]
    given_name: Option<String>,
    #[serde(rename = "familyName", skip_serializing_if = "Option::is_none")]
    family_name: Option<String>,
}

impl ScimName {
    fn from_metadata(metadata: &Value) -> Option<Self> {
        let formatted = scim_metadata::get_str(metadata, "formatted");
        let given_name = scim_metadata::get_str(metadata, "givenName");
        let family_name = scim_metadata::get_str(metadata, "familyName");
        if formatted.is_none() && given_name.is_none() && family_name.is_none() {
            return None;
        }
        Some(Self {
            formatted,
            given_name,
            family_name,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct ScimEmail {
    value: String,
    primary: bool,
}

/// X7 G8 / W7. One entry, always primary, with no `type`: AXIAM holds one
/// number and does not know what kind it is. Emitting a made-up `"work"` would
/// be answering a question nobody asked it.
#[derive(Serialize)]
pub struct ScimPhone {
    value: String,
    primary: bool,
}

/// X7 G8 / W7. The `Debug` impls on both of these redact, for the reason
/// `axiam_core::models::user::User`'s does — SCIM handlers log requests and
/// responses at debug level in more deployments than not.
impl std::fmt::Debug for ScimPhone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScimPhone")
            .field("value", &"<redacted>")
            .field("primary", &self.primary)
            .finish()
    }
}

#[derive(Serialize)]
pub struct ScimAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    formatted: Option<String>,
    #[serde(rename = "streetAddress", skip_serializing_if = "Option::is_none")]
    street_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(rename = "postalCode", skip_serializing_if = "Option::is_none")]
    postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    primary: bool,
}

impl std::fmt::Debug for ScimAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScimAddress")
            .field("primary", &self.primary)
            .finish_non_exhaustive()
    }
}

impl From<&Address> for ScimAddress {
    fn from(a: &Address) -> Self {
        Self {
            formatted: a.formatted.clone(),
            street_address: a.street_address.clone(),
            locality: a.locality.clone(),
            region: a.region.clone(),
            postal_code: a.postal_code.clone(),
            country: a.country.clone(),
            primary: true,
        }
    }
}

/// Shared by `ScimUser` and `ScimGroup` (`groups.rs` constructs this
/// directly — fields are `pub(crate)` for exactly that reuse).
#[derive(Debug, Serialize)]
pub struct ScimMeta {
    #[serde(rename = "resourceType")]
    pub(crate) resource_type: &'static str,
    pub(crate) created: DateTime<Utc>,
    #[serde(rename = "lastModified")]
    pub(crate) last_modified: DateTime<Utc>,
    pub(crate) location: String,
}

#[derive(Debug, Serialize)]
pub struct ScimUser {
    schemas: [&'static str; 1],
    id: String,
    #[serde(rename = "externalId", skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<ScimName>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    emails: Vec<ScimEmail>,
    /// X7 G8 / W7. Omitted rather than emitted empty, per RFC 7643 §3.1:
    /// "attributes that have no value SHOULD be omitted".
    #[serde(rename = "phoneNumbers", skip_serializing_if = "Vec::is_empty")]
    phone_numbers: Vec<ScimPhone>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<ScimAddress>,
    active: bool,
    meta: ScimMeta,
}

pub(crate) fn location_url(req: &HttpRequest, kind: &str, id: &str) -> String {
    let ci = req.connection_info();
    format!("{}://{}/scim/v2/{kind}/{id}", ci.scheme(), ci.host())
}

impl ScimUser {
    fn from_user(user: &User, req: &HttpRequest) -> Self {
        let id = user.id.to_string();
        Self {
            schemas: [USER_SCHEMA],
            external_id: scim_metadata::get_str(&user.metadata, "externalId"),
            user_name: user.username.clone(),
            name: ScimName::from_metadata(&user.metadata),
            emails: if user.email.is_empty() {
                vec![]
            } else {
                vec![ScimEmail {
                    value: user.email.clone(),
                    primary: true,
                }]
            },
            phone_numbers: user
                .phone_number
                .iter()
                .map(|value| ScimPhone {
                    value: value.clone(),
                    primary: true,
                })
                .collect(),
            addresses: user.address.iter().map(ScimAddress::from).collect(),
            active: user.status == UserStatus::Active,
            meta: ScimMeta {
                resource_type: "User",
                created: user.created_at,
                last_modified: user.updated_at,
                location: location_url(req, "Users", &id),
            },
            id,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ScimListResponse<T> {
    schemas: [&'static str; 1],
    #[serde(rename = "totalResults")]
    total_results: u64,
    #[serde(rename = "itemsPerPage")]
    items_per_page: u64,
    #[serde(rename = "startIndex")]
    start_index: u64,
    #[serde(rename = "Resources")]
    resources: Vec<T>,
}

impl<T> ScimListResponse<T> {
    pub(crate) fn new(resources: Vec<T>, total: u64, start_index: u64) -> Self {
        Self {
            schemas: [SCIM_LIST_RESPONSE_SCHEMA],
            total_results: total,
            items_per_page: resources.len() as u64,
            start_index,
            resources,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ScimListQuery {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(rename = "startIndex", default)]
    pub start_index: Option<u64>,
    #[serde(default)]
    pub count: Option<u64>,
}

pub(crate) fn start_index_to_offset(start_index: Option<u64>) -> u64 {
    start_index.unwrap_or(1).max(1) - 1
}

pub(crate) fn clamp_count(count: Option<u64>) -> u64 {
    count.unwrap_or(50).min(200)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /scim/v2/Users`
pub async fn list<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    query: web::Query<ScimListQuery>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let query = query.into_inner();
    let start_index = query.start_index.unwrap_or(1).max(1);
    let offset = start_index_to_offset(query.start_index);
    let limit = clamp_count(query.count);

    let Some(raw_filter) = query.filter else {
        return list_unfiltered(&http_req, &user, &state, offset, limit, start_index).await;
    };

    let filter = crate::filter::parse_eq_filter(&raw_filter, &["username", "externalid"])?;
    match filter.attr.as_str() {
        "username" => {
            let found = state
                .user_repo
                .find_by_user_name(user.tenant_id(), &filter.value)
                .await?;
            let total = found.len() as u64;
            let resources: Vec<ScimUser> = found
                .iter()
                .skip(offset as usize)
                .take(limit as usize)
                .map(|u| ScimUser::from_user(u, &http_req))
                .collect();
            Ok(HttpResponse::Ok().json(ScimListResponse::new(resources, total, start_index)))
        }
        "externalid" => {
            let result = state
                .user_repo
                .list_by_external_id(
                    user.tenant_id(),
                    &filter.value,
                    Pagination {
                        offset,
                        limit,
                        search: None,
                    },
                )
                .await?;
            let page: Vec<ScimUser> = result
                .items
                .iter()
                .map(|u| ScimUser::from_user(u, &http_req))
                .collect();
            Ok(HttpResponse::Ok().json(ScimListResponse::new(page, result.total, start_index)))
        }
        // parse_eq_filter already rejects anything not in the allow-list.
        _ => unreachable!("parse_eq_filter enforces the allowed-attribute list"),
    }
}

async fn list_unfiltered<C: Connection + Clone>(
    http_req: &HttpRequest,
    user: &ScimPrincipal,
    state: &web::Data<AppState<C>>,
    offset: u64,
    limit: u64,
    start_index: u64,
) -> Result<HttpResponse, ScimError> {
    if limit == 0 {
        // Still need an accurate totalResults; LIMIT 1 gets it cheaply.
        let probe = state
            .user_repo
            .list(
                user.tenant_id(),
                Pagination {
                    offset: 0,
                    limit: 1,
                    search: None,
                },
            )
            .await?;
        return Ok(HttpResponse::Ok().json(ScimListResponse::<ScimUser>::new(
            vec![],
            probe.total,
            start_index,
        )));
    }
    let result = state
        .user_repo
        .list(
            user.tenant_id(),
            Pagination {
                offset,
                limit,
                search: None,
            },
        )
        .await?;
    let resources: Vec<ScimUser> = result
        .items
        .iter()
        .map(|u| ScimUser::from_user(u, http_req))
        .collect();
    Ok(HttpResponse::Ok().json(ScimListResponse::new(resources, result.total, start_index)))
}

/// `GET /scim/v2/Users/{id}`
pub async fn get<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    let target = state
        .user_repo
        .get_by_id(user.tenant_id(), path.into_inner())
        .await?;
    Ok(HttpResponse::Ok().json(ScimUser::from_user(&target, &http_req)))
}

/// The keys of `metadata.scim` this module writes.
const SCIM_NAME_FIELDS: [&str; 4] = ["externalId", "givenName", "familyName", "formatted"];

fn build_scim_metadata(external_id: &Option<String>, name: &Option<ScimNameInput>) -> Value {
    let mut metadata = json!({});
    if let Some(ext) = external_id {
        scim_metadata::set_str(&mut metadata, "externalId", Some(ext.clone()));
    }
    if let Some(name) = name {
        if let Some(g) = &name.given_name {
            scim_metadata::set_str(&mut metadata, "givenName", Some(g.clone()));
        }
        if let Some(f) = &name.family_name {
            scim_metadata::set_str(&mut metadata, "familyName", Some(f.clone()));
        }
        if let Some(fmt) = &name.formatted {
            scim_metadata::set_str(&mut metadata, "formatted", Some(fmt.clone()));
        }
    }
    metadata
}

/// A random, high-entropy password for SCIM-provisioned users that didn't
/// supply one. Never returned to any caller; the account is expected to
/// authenticate via SSO/federation, not a local password.
fn random_password() -> String {
    format!("{}{}", Uuid::new_v4(), Uuid::new_v4())
}

/// SA-06 (N7, S-7): refuse a SCIM write of a password when the tenant's
/// effective OPAQUE mode is `required`.
///
/// Every write of `password_hash` retires the user's OPAQUE record in the same
/// transaction (`UserRepository::update`), and SCIM has no way to supply a new
/// one: the protocol carries a plaintext `password`, and an OPAQUE record is
/// computed on the client so that the server never sees one. Under `required`
/// the Argon2 login path is refused (`handlers::auth`), so the record SCIM
/// deleted was the user's only usable credential. Refused with RFC 7644 §3.12's
/// `mutability` — the attribute is not writable *in this tenant's mode* —
/// rather than silently locking the person out. `optional` and `off` are
/// unchanged: under `optional` the Argon2 login still works.
///
/// The mode is read the way every other handler reads it: the tenant's
/// organization, then the effective (organization over tenant) settings.
async fn refuse_password_write_under_opaque_required<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
) -> Result<(), ScimError> {
    use axiam_core::repository::{SettingsRepository as _, TenantRepository as _};

    let tenant = state.tenant_repo.get_by_id(tenant_id).await?;
    let settings = state
        .settings_repo
        .get_effective_settings(tenant.organization_id, tenant_id)
        .await?;
    if settings.opaque.opaque_mode == axiam_core::models::opaque::OpaqueMode::Required {
        return Err(ScimError::mutability(
            "\"password\" cannot be written over SCIM while this tenant's OPAQUE mode is \
             `required`: the write would delete the user's OPAQUE record, and SCIM cannot \
             supply a new one. The user sets a password through the self-service flow",
        ));
    }
    Ok(())
}

/// Whether `password` is the one `stored` is the hash of.
async fn repeats_password<C: Connection + Clone>(
    state: &AppState<C>,
    stored: &str,
    password: &str,
) -> AxiamResult<bool> {
    let peppers = state.auth_config.peppers();
    let (password, stored) = (password.to_owned(), stored.to_owned());
    state
        .hash_gate()
        // A stored value that is no hash is not this password.
        .run(move || {
            peppers
                .verify(&password, &stored)
                .is_ok_and(|verdict| verdict.is_match())
        })
        .await
}

/// Keep a replaced password's hash for the history rule. The new password is
/// already written, so a failure is logged, not answered.
async fn remember_password<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    replaced: String,
) {
    use axiam_core::repository::PasswordHistoryRepository as _;

    if let Err(error) = state
        .password_history_repo
        .create(CreatePasswordHistoryEntry {
            tenant_id,
            user_id,
            password_hash: replaced,
        })
        .await
    {
        tracing::error!(%tenant_id, %user_id, %error, "the replaced password was not kept in history");
    }
}

/// `POST /scim/v2/Users`
pub async fn create<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    body: DeferredJson<ScimUserWrite>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    attribute_token_write(&state, &http_req, &user).await;
    let req = read_or_return!(body).into_inner();

    let email = primary_email(&req.emails).ok_or_else(|| {
        ScimError::invalid_value(
            "\"emails\" with at least one entry is required to provision an AXIAM user",
        )
    })?;

    if let Some(password) = &req.password {
        refuse_password_write_under_opaque_required(&state, user.tenant_id()).await?;
        check_new_password(&state, user.tenant_id(), None, password).await?;
    }
    let metadata = build_scim_metadata(&req.external_id, &req.name);
    let no_own_password = req.password.is_none();
    let password = req.password.clone().unwrap_or_else(random_password);

    let mut input = CreateUser {
        tenant_id: user.tenant_id(),
        username: req.user_name.clone(),
        email,
        password,
        metadata: Some(metadata),
    };

    // PC-1 `user.pre_create`, at the point `POST /api/v1/users` asks it: after
    // the caller's permission and the format checks, before the write. A
    // refusal is a SCIM `403` and leaves no account.
    axiam_api_rest::reactor_hooks::user_pre_create(
        &state.events.reactor_gate,
        user.tenant_id(),
        &mut input,
    )
    .await?;
    validate_email_format(&input.email)?;
    refuse_taken_names(
        &state,
        user.tenant_id(),
        &[input.username.clone(), input.email.clone()],
        None,
    )
    .await?;

    // Mirrors handlers::users::create exactly (axiam-api-rest): the
    // Art. 7 proof-of-consent row is written in the SAME transaction as the
    // user, so a SCIM-provisioned user can never exist without it either.
    let ip_address = client_ip(&http_req);
    let ua = user_agent(&http_req);
    let created = state
        .user_repo
        .create_with_consent(
            input,
            EmailSource::Scim,
            "terms_of_service",
            "current",
            ip_address,
            ua,
        )
        .await?;
    // Committed, as the events below: raised here so that a later failure of
    // this request cannot drop them (TA-66).
    raise_notification(&http_req, NotificationEventType::UserCreated);

    // CreateUser has no `status` field — every new user starts
    // PendingVerification regardless of what was requested, which SCIM's
    // `active` (== status == Active) would read back as `false` even for a
    // fixture that explicitly asked for `active: true`. Set the status
    // explicitly with a follow-up update so `active` in the create response
    // matches what was requested, in both directions.
    let final_status = if req.active {
        UserStatus::Active
    } else {
        UserStatus::Inactive
    };
    let final_user = state
        .user_repo
        .update(
            user.tenant_id(),
            created.id,
            UpdateUser {
                status: Some(final_status),
                // W7 — written on the same follow-up update the status already
                // needed, so provisioning a user with a telephone number costs
                // no extra round trip. `Some(None)` when the client sent none,
                // because a create is a statement about the whole resource.
                phone_number: Some(primary_phone(&req.phone_numbers)),
                address: Some(primary_address(&req.addresses)),
                ..Default::default()
            },
        )
        .await?;

    // S2-R1: without a `password` the account has none of its own, exactly as
    // one a provider sign-in created: nobody holds the random value stored for
    // it, so wrong guesses are not counted for it and lock nobody out. Best
    // effort: the account exists either way, and unmarked it is counted.
    if no_own_password
        && let Err(error) = state
            .user_repo
            .mark_federation_provisioned(user.tenant_id(), final_user.id)
            .await
    {
        tracing::warn!(
            tenant_id = %user.tenant_id(),
            user_id = %final_user.id,
            %error,
            "SCIM: the account was created without a password and could not be marked so"
        );
    }

    // Same webhook event/payload shape as native user creation.
    state
        .emit_webhook(
            final_user.tenant_id,
            "user.created",
            json!({ "id": final_user.id, "username": final_user.username }),
        )
        .await;

    let scim_user = ScimUser::from_user(&final_user, &http_req);
    Ok(HttpResponse::Created()
        .append_header(("Location", scim_user.meta.location.clone()))
        .json(scim_user))
}

/// SR6-1 "Own-account guard": a token AXIAM minted for an OAuth2 client
/// (`client_id` claim) must not rewrite or delete the caller's **own** record
/// through SCIM — the password, e-mail and username are the person's own acts,
/// and `PUT /users/{self}`, the password change and `POST /account/delete`
/// already demand a first-party sign-in. Refused `403` before any read or
/// write. A provisioning token and an administrator acting on another user are
/// unaffected.
fn require_first_party_for_own_record(user: &ScimPrincipal, id: Uuid) -> Result<(), ScimError> {
    if let ScimPrincipal::Jwt(caller) = user
        && caller.user_id == id
    {
        caller.require_console_sign_in()?;
    }
    Ok(())
}

/// Who vouches for an address the caller writes into the account `id` (M-1):
/// the provisioning client, except for the account it is signed in as, which
/// for a provisioning token is the one it is bound to. Changing that one is
/// self-service, as at `PUT /api/v1/users/{id}`.
fn vouches_for(caller: &ScimPrincipal, id: Uuid) -> Option<EmailSource> {
    (caller.user_id() != id).then_some(EmailSource::Scim)
}

/// N-047: `400` for an address that is none, unless it is the one the account
/// already has: a sync repeats it.
fn refuse_malformed_change(current: &User, address: &str) -> Result<(), ScimError> {
    if current.email != address {
        validate_email_format(address)?;
    }
    Ok(())
}

/// `409` when `current` would be set `Active` while it has an open
/// account-lock report (O-7c).
///
/// O-7b made every native reactivation path answer 409 while a report is open
/// (only the reviewed unlock completes the credential wipe and lets the
/// reviewer pick the reset target). A SCIM write is the same reactivation, so
/// it is refused on the same terms: `PUT` with `active: true` and a `PATCH`
/// that sets `active` true. `active: false` and writes that leave `active`
/// alone are not reactivations and pass.
///
/// Called after the request is parsed and before anything is written, so a
/// refusal applies nothing. No `scimType`: RFC 7644 §3.12 defines `uniqueness`
/// as the only one for 409 and `mutability` as 400's, and neither describes
/// this.
///
/// Whatever status `current` was read with (wave-4 review, L4): a read that
/// raced the lock may still say `Active`. This check gives the friendly
/// error; the repository's `update()` refuses the same write inside its own
/// transaction, so a lock that lands after this check still holds.
async fn refuse_reactivation_with_open_report<C: Connection + Clone>(
    state: &AppState<C>,
    current: &User,
) -> Result<(), ScimError> {
    if state
        .mail
        .account_lock_report_repo
        .has_open_report(current.tenant_id, current.id)
        .await?
    {
        return Err(ScimError::new(
            StatusCode::CONFLICT,
            "the account is locked by an open account-lock report and cannot be \
             reactivated through SCIM; a reviewer resolves it in AXIAM",
        ));
    }
    Ok(())
}

/// `PUT /scim/v2/Users/{id}` — full replace (RFC 7644 §3.5.1).
///
/// `409`, and nothing written, when the account is locked and the request would
/// reactivate it or change its `userName` or e-mail address (S2-R2, H-144
/// follow-up): only an administrator unlocks an account, and who it belongs to
/// is settled by a person. `active: false` ends the account's sessions and
/// leaves it locked.
///
/// A changed e-mail address is written unverified and is sent the verification
/// mail (H-085); so is one a `PATCH` changes. The previous address, if it was
/// verified, is told, with the link that locks the account (SCIM-NOTICE).
pub async fn replace<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<ScimUserWrite>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    attribute_token_write(&state, &http_req, &user).await;
    let id = path.into_inner();
    require_first_party_for_own_record(&user, id)?;
    let body = read_or_return!(body);
    let current = state.user_repo.get_by_id(user.tenant_id(), id).await?;
    let req = body.into_inner();
    if req.active {
        refuse_reactivation_with_open_report(&state, &current).await?;
    }
    // PUT does not write the `password` it may carry (the hash is only ever
    // written by create and PATCH), but a client that sends one is told, under
    // `required`, that it cannot be set rather than that it was.
    if req.password.is_some() {
        refuse_password_write_under_opaque_required(&state, user.tenant_id()).await?;
    }

    let email = primary_email(&req.emails).ok_or_else(|| {
        ScimError::invalid_value("\"emails\" with at least one entry is required")
    })?;
    refuse_malformed_change(&current, &email)?;
    // A name or address the account has is not asked about: a sync repeats it.
    let names = changed_names([
        (Some(&req.user_name), &current.username),
        (Some(&email), &current.email),
    ]);
    refuse_taken_names(&state, user.tenant_id(), &names, Some(id)).await?;

    // PUT is a full replace of the SCIM-visible representation: every key of
    // the "scim" sub-object that the request does not give is removed, and no
    // other top-level key of `metadata` is written.
    let mut scim = serde_json::Map::new();
    let stored = current.metadata.get("scim").and_then(Value::as_object);
    for field in SCIM_NAME_FIELDS.iter().copied().chain(
        stored
            .into_iter()
            .flat_map(|s| s.keys().map(String::as_str)),
    ) {
        scim.insert(field.to_owned(), Value::Null);
    }
    let mut built = build_scim_metadata(&req.external_id, &req.name);
    if let Some(Value::Object(given)) = built.get_mut("scim") {
        scim.append(given);
    }
    let metadata = json!({ "scim": scim });

    let status = if req.active {
        UserStatus::Active
    } else {
        UserStatus::Inactive
    };

    let (updated, replaced_address) = state
        .user_repo
        .update_with_replaced_address(
            user.tenant_id(),
            id,
            UpdateUser {
                username: Some(req.user_name.clone()),
                email: Some(email),
                unverify_changed_email: true,
                status: Some(status.clone()),
                metadata: Some(metadata),
                // W7 — `PUT` replaces the resource (RFC 7644 §3.5.1), so an
                // omitted `phoneNumbers` clears the stored number rather than
                // leaving it. That is the behaviour a provisioning client
                // relies on to *remove* an attribute, and it is also what
                // makes an identity provider the source of truth rather than
                // one of two.
                phone_number: Some(primary_phone(&req.phone_numbers)),
                address: Some(primary_address(&req.addresses)),
                hold_while_locked: true,
                email_vouched_by: vouches_for(&user, id),
                ..Default::default()
            },
        )
        .await?;
    raise_notification(&http_req, NotificationEventType::UserUpdated);

    // D7 parity with handlers::users::update: a PUT can narrow access via
    // `status`, so flush this subject's cached authz decisions. The write is
    // committed: a failure from here on is answered after the events are out.
    let mut failed: Option<AxiamError> = authz
        .get_ref()
        .as_ref()
        .invalidate_subject(user.tenant_id(), id)
        .await
        .err();

    // SEC-098: a PUT carrying `active: false` is the RFC 7644 §3.5.1 spelling
    // of a deactivation and must revoke on the same terms as the PATCH one.
    // G-5 (D-52): the deactivation, and the sessions it revokes, are one cause.
    with_cause(Some(InitiatingEntity::Admin), async {
        if status == UserStatus::Inactive
            && let Err(e) =
                revoke_live_credentials(&state, user.tenant_id(), id, "scim.deactivated").await
        {
            failed.get_or_insert(e);
        }
        emit_account_state(&state, &current.status, &updated).await;
    })
    .await;

    state
        .emit_webhook(
            updated.tenant_id,
            "user.updated",
            json!({ "id": updated.id, "username": updated.username }),
        )
        .await;
    tell_previous_address(&state, &user, &http_req, replaced_address, &updated, false).await;
    if address_needs_verification(&current, &updated) {
        send_verification_mail(&state, &updated).await;
    }
    if let Some(e) = failed {
        return Err(e.into());
    }

    Ok(HttpResponse::Ok().json(ScimUser::from_user(&updated, &http_req)))
}

/// SCIM-NOTICE: tell the address a write replaced, as after a change through
/// `PUT /api/v1/users/{id}`. `password_changed`: the same request set the
/// password, which the notice then says.
///
/// The audit row names the account the request was made as, which for a
/// provisioning token is the one it is bound to, and then the token.
async fn tell_previous_address<C: Connection + Clone>(
    state: &AppState<C>,
    caller: &ScimPrincipal,
    http_req: &HttpRequest,
    replaced: Option<ReplacedAddress>,
    updated: &User,
    password_changed: bool,
) {
    let mut source = json!({ "source": "scim" });
    if let Some(token_id) = caller.token_id() {
        source["scim_token_id"] = json!(token_id);
    }
    let by = AddressChangedBy {
        actor_id: caller.user_id(),
        actor_type: ActorType::User,
        ip_address: client_ip(http_req),
        source,
    };
    notify_previous_address(state, replaced.as_ref(), updated, password_changed, by).await;
}

/// Whether a write of the address left it unverified and nobody has been sent
/// the link yet: `before` is what this request read, `after` what it wrote. The
/// repository decides on the row as it was at the write
/// (`UpdateUser::unverify_changed_email`), so an address equal to the one read
/// here can still have lost its verification.
fn address_needs_verification(before: &User, after: &User) -> bool {
    after.email_verified_at.is_none()
        && (after.email != before.email || before.email_verified_at.is_some())
}

/// H-085: a changed address was written unverified, whoever vouches for it to
/// the identity provider, so it is sent the link that verifies it, as after an
/// address change through `PUT /api/v1/users/{id}` (O-7b). Best effort, as
/// there: the write is committed, and the link can be asked for again.
async fn send_verification_mail<C: Connection + Clone>(state: &AppState<C>, user: &User) {
    axiam_api_rest::handlers::email_verification::enqueue_verification_email(
        state,
        user.tenant_id,
        user.id,
        &user.email,
    )
    .await;
}

/// Revoke every live credential a user holds (SEC-098).
///
/// Both chokepoints, exactly as `AuthService::revoke_all_sessions` does them:
/// the session table (which backs the session-flow refresh token) *and* the
/// OAuth2 refresh-token table. They are two tables and a credential change
/// that hits only one leaves the other spendable.
///
/// # Why SCIM needs this and the native handlers were allowed not to
///
/// Flushing `invalidate_subject` — which every SCIM write already did — clears
/// the *authorization decision* cache. It does not touch a single credential:
/// the attacker's access token still validates until it expires, and their
/// refresh token still mints new ones. So a password rotated through SCIM to
/// lock out a compromised account, or an `active: false` written by an IdP's
/// offboarding job, left the session it was meant to kill alive.
///
/// SCIM is the path an IdP drives *deprovisioning* through. RFC 7644's
/// consumers — Okta, Entra — treat `active: false` and `DELETE` as "this
/// person is gone as of now", and the immediacy is the whole reason the
/// integration exists.
///
/// Both tables are attempted, and the first failure is returned, so the write
/// is answered as failed and the provider retries (S1 gate B). The retry runs
/// this again: it is asked of the status or password the request writes, not
/// of a change, and both writes are repeatable.
async fn revoke_live_credentials<C: Connection + Clone>(
    state: &AppState<C>,
    tenant_id: Uuid,
    user_id: Uuid,
    reason: &'static str,
) -> AxiamResult<()> {
    use axiam_core::repository::{RefreshTokenRepository, SessionRepository};

    let sessions = state
        .session_repo
        .invalidate_user_sessions(tenant_id, user_id)
        .await;
    if let Err(e) = &sessions {
        tracing::error!(
            %tenant_id, %user_id, reason, error = %e,
            "SCIM: could not invalidate sessions after a credential-affecting write"
        );
    }
    let refresh_tokens = state
        .refresh_token_repo
        .revoke_all_for_user(tenant_id, user_id)
        .await;
    match &refresh_tokens {
        Ok(revoked) => tracing::info!(
            target: "axiam::audit",
            event = "scim.credentials_revoked",
            %tenant_id, %user_id, reason, oauth2_tokens_revoked = revoked,
            sessions_revoked = sessions.is_ok(),
            "SCIM write revoked the user's OAuth2 refresh tokens"
        ),
        Err(e) => tracing::error!(
            %tenant_id, %user_id, reason, error = %e,
            "SCIM: could not revoke OAuth2 refresh tokens after a credential-affecting write"
        ),
    }
    sessions?;
    refresh_tokens?;
    Ok(())
}

/// G-5 (D-52): the RISC event a status written through SCIM amounts to —
/// `active: false` disables an account that was not `Inactive`, `active: true`
/// enables one that was. Anything else (a lock-out, a first activation of a
/// pending account) is neither, unless an account-lock report still owes an
/// enabling ([`announce_enabled`]).
async fn emit_account_state<C: Connection + Clone>(
    state: &AppState<C>,
    before: &UserStatus,
    after: &User,
) {
    match (before, &after.status) {
        (previous, UserStatus::Inactive) if *previous != UserStatus::Inactive => {
            state
                .ssf
                .emitter
                .account_disabled(after.tenant_id, after)
                .await;
        }
        // Also an account a lock report announced as disabled (#1111).
        (previous, UserStatus::Active) => {
            announce_enabled(state, after, *previous == UserStatus::Inactive).await;
        }
        _ => {}
    }
}

/// Whether a parsed PATCH asks for no change at all.
///
/// # Every settable field has to appear here
///
/// This is the guard that decides whether `update` is called, so a field the
/// list forgets is a field a PATCH cannot write — and it fails in the worst
/// possible way, with `200 OK` and the unchanged resource echoed back. A caller
/// that sets only that attribute is told it succeeded.
///
/// `phone_number` and `address` (X7 G8 / W7) were added to `UpdateUser` and to
/// the PATCH parser and not to this list, so `PATCH /scim/v2/Users/{id}` with
/// `phoneNumbers` and `addresses` — nothing else — answered 200, wrote nothing,
/// and the OIDF `oidcc-scope-address` and `oidcc-scope-phone` modules then
/// reported UserInfo withholding claims for a user who did not in fact have
/// them. Four release gates were examined before the missing line was found,
/// because every one of them was working.
fn user_patch_is_noop(u: &UpdateUser) -> bool {
    // Destructured rather than field-tested, so that adding a field to
    // `UpdateUser` fails to compile here instead of silently becoming
    // unwritable. The `..` cases are the ones SCIM never sets.
    let UpdateUser {
        username,
        email,
        status,
        metadata,
        password_hash,
        phone_number,
        address,
        ..
    } = u;
    username.is_none()
        && email.is_none()
        && status.is_none()
        && metadata.is_none()
        && password_hash.is_none()
        && phone_number.is_none()
        && address.is_none()
}

/// The `metadata` patch a SCIM PATCH asks for: only the keys it names, `null`
/// for a removed one, so that a concurrent writer's keys stay.
fn apply_user_delta_metadata(delta: &UserPatchDelta) -> Option<Value> {
    let changes = [
        &delta.external_id,
        &delta.given_name,
        &delta.family_name,
        &delta.formatted,
    ];
    let scim: serde_json::Map<String, Value> = SCIM_NAME_FIELDS
        .iter()
        .zip(changes)
        .filter_map(|(field, change)| {
            let value = change.as_ref()?.clone();
            Some((
                (*field).to_owned(),
                value.map_or(Value::Null, Value::String),
            ))
        })
        .collect();
    (!scim.is_empty()).then(|| json!({ "scim": scim }))
}

/// `PATCH /scim/v2/Users/{id}` (RFC 7644 §3.5.2) — op subset in
/// [`crate::patch`]. A locked account is refused as by `PUT`, and so is a
/// password for it: a sign-in with it must not follow the unlock.
pub async fn patch<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
    body: DeferredJson<PatchRequest>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    attribute_token_write(&state, &http_req, &user).await;
    let id = path.into_inner();
    require_first_party_for_own_record(&user, id)?;
    let body = read_or_return!(body);
    let current = state.user_repo.get_by_id(user.tenant_id(), id).await?;
    let delta = parse_user_patch(&body.into_inner())?;
    if delta.active == Some(true) {
        refuse_reactivation_with_open_report(&state, &current).await?;
    }

    // Hash with the server-configured pepper, exactly as the bootstrap and login
    // paths do (see `axiam_api_rest::handlers::bootstrap`). Hashing with `None`
    // here would store a hash computed WITHOUT the pepper while login verifies
    // WITH it, so every SCIM-provisioned user would fail authentication.
    //
    // G-3 (T23.3.2): never for a directory account. Its password belongs to
    // the tenant's directory, and a local hash written here would be a second
    // credential for the account that the directory's own policy never sees —
    // the takeover path that refusing local password writes exists to close.
    // `mutability` is RFC 7644 §3.12's own `scimType` for an attribute the
    // caller may not write.
    if delta.password.is_some() && current.is_directory_account() {
        return Err(ScimError::mutability(
            "\"password\" is managed by the tenant's directory for this account",
        ));
    }
    if delta.password.is_some() {
        refuse_password_write_under_opaque_required(&state, user.tenant_id()).await?;
    }
    // The tenant's rules, as for every write of a password (N-046). The history
    // keeps a replaced password only: a provisioner that sends the same one on
    // every sync must not find it there.
    let mut replaced_hash = None;
    let password_hash = match &delta.password {
        Some(pw) => {
            check_new_password(&state, user.tenant_id(), Some(id), pw).await?;
            if !current.password_hash.is_empty()
                && !repeats_password(&state, &current.password_hash, pw).await?
            {
                replaced_hash = Some(current.password_hash.clone());
            }
            Some(
                state
                    .hash_gate()
                    .hash(state.auth_config.peppers(), pw)
                    .await?,
            )
        }
        None => None,
    };

    if let Some(address) = &delta.email {
        refuse_malformed_change(&current, address)?;
    }
    let names = changed_names([
        (delta.username.as_ref(), &current.username),
        (delta.email.as_ref(), &current.email),
    ]);
    refuse_taken_names(&state, user.tenant_id(), &names, Some(id)).await?;

    let update = UpdateUser {
        username: delta.username.clone(),
        email: delta.email.clone(),
        unverify_changed_email: true,
        status: delta.active.map(|a| {
            if a {
                UserStatus::Active
            } else {
                UserStatus::Inactive
            }
        }),
        metadata: apply_user_delta_metadata(&delta),
        password_hash,
        // W7 — `None` when the PATCH said nothing about the attribute, which
        // is the whole difference between PATCH and PUT: a partial update
        // leaves an unmentioned telephone number alone, where a `PUT` that
        // omits it clears it.
        phone_number: delta.phone_number.clone(),
        address: delta.address.clone(),
        hold_while_locked: true,
        email_vouched_by: vouches_for(&user, id),
        ..Default::default()
    };

    // SEC-098: read before `update` is moved. A password write and a
    // deactivation are the two PATCH shapes that must not leave a live
    // credential behind.
    let revocation_reason = match (
        update.password_hash.is_some(),
        update.status == Some(UserStatus::Inactive),
    ) {
        (true, _) => Some("scim.password_set"),
        (false, true) => Some("scim.deactivated"),
        (false, false) => None,
    };

    let updated = if user_patch_is_noop(&update) {
        current
    } else {
        let password_written = update.password_hash.is_some();
        let (u, replaced_address) = state
            .user_repo
            .update_with_replaced_address(user.tenant_id(), id, update)
            .await?;
        raise_notification(&http_req, NotificationEventType::UserUpdated);
        if let Some(replaced) = replaced_hash {
            remember_password(&state, user.tenant_id(), id, replaced).await;
        }
        // Committed: a failure from here on is answered after the events are out.
        let mut failed: Option<AxiamError> = authz
            .get_ref()
            .as_ref()
            .invalidate_subject(user.tenant_id(), id)
            .await
            .err();
        // G-5 (D-52): the change, the credentials it revokes and the events they
        // produce are one cause.
        with_cause(Some(InitiatingEntity::Admin), async {
            if let Some(reason) = revocation_reason
                && let Err(e) = revoke_live_credentials(&state, user.tenant_id(), id, reason).await
            {
                failed.get_or_insert(e);
            }
            if password_written {
                state
                    .ssf
                    .emitter
                    .credential_changed(
                        u.tenant_id,
                        u.id,
                        CredentialType::Password,
                        ChangeType::Update,
                        InitiatingEntity::Admin,
                        CredentialDetail::default(),
                    )
                    .await;
                mail_password_changed(
                    &state,
                    u.tenant_id,
                    u.id,
                    PasswordChangedBy::AdministratorOrSystem,
                )
                .await;
            }
            emit_account_state(&state, &current.status, &u).await;
        })
        .await;
        state
            .emit_webhook(
                u.tenant_id,
                "user.updated",
                json!({ "id": u.id, "username": u.username }),
            )
            .await;
        tell_previous_address(
            &state,
            &user,
            &http_req,
            replaced_address,
            &u,
            password_written,
        )
        .await;
        if delta.email.is_some() && address_needs_verification(&current, &u) {
            send_verification_mail(&state, &u).await;
        }
        if let Some(e) = failed {
            return Err(e.into());
        }
        u
    };

    Ok(HttpResponse::Ok().json(ScimUser::from_user(&updated, &http_req)))
}

/// `DELETE /scim/v2/Users/{id}`
///
/// The endpoint an identity provider calls when someone leaves. It ends every
/// credential of the account before the row is tombstoned (SB-14, audit lead
/// N14), through the routine the administrator's `DELETE /api/v1/users/{id}`
/// and the Art. 17 purge also run: sessions and refresh tokens, federation
/// links, passkeys, password history, the OPAQUE record, SCIM provisioning
/// tokens, group memberships and role assignments, and the account's `User`
/// certificates, revoked (and so on their issuers' revocation lists) while the
/// account's names, which certificates issued without a binding are matched
/// by, are still on the row.
pub async fn delete<C: Connection + Clone>(
    http_req: HttpRequest,
    user: ScimPrincipal,
    authz: AuthzData,
    state: web::Data<AppState<C>>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ScimError> {
    require_scim_provision(&user, authz.get_ref().as_ref()).await?;
    attribute_token_write(&state, &http_req, &user).await;
    let id = path.into_inner();
    require_first_party_for_own_record(&user, id)?;
    let tenant_id = user.tenant_id();
    // The account as it is before anything is written: the certificate
    // revocation matches by its names, and G-5 (D-53 (2)) the subject of an
    // `account-purged` is captured from it — afterwards the row holds no
    // address. An account that does not exist ends nothing: the delete below
    // answers 404.
    let target = match state.user_repo.get_by_id(tenant_id, id).await {
        Ok(target) => Some(target),
        Err(AxiamError::NotFound { .. }) => None,
        Err(error) => return Err(error.into()),
    };
    let purged_subject = target.as_ref().map(SsfSubject::from_user);

    // SEC-098 / SB-14: the revocations, the tombstone and the purge are one
    // cause — one `txn`, an administrator as the initiating entity. The
    // credentials end first and fail-closed: an error leaves the account as
    // it was, for the provider's retry, rather than a tombstone with a live
    // certificate or passkey.
    let certificates_revoked = with_cause(Some(InitiatingEntity::Admin), async {
        let mut certificates_revoked = match target.as_ref() {
            Some(t) => {
                axiam_api_rest::subject_credentials::end_account_credentials(&state, t)
                    .await?
                    .certificates_revoked
            }
            None => 0,
        };
        state.user_repo.delete(tenant_id, id).await?;
        raise_notification(&http_req, NotificationEventType::UserDeleted);
        if let Some(t) = target.as_ref() {
            certificates_revoked +=
                axiam_api_rest::subject_credentials::revoke_late_certificates(&state, t).await;
        }
        if let Some(subject) = purged_subject {
            state.ssf.emitter.account_purged(tenant_id, subject).await;
        }
        Ok::<u64, ScimError>(certificates_revoked)
    })
    .await;

    // Whether or not the deletion was completed: the memberships and roles may
    // have gone before the step that failed.
    let flushed = authz
        .get_ref()
        .as_ref()
        .invalidate_subject(tenant_id, id)
        .await;
    let certificates_revoked = certificates_revoked?;

    axiam_api_rest::subject_credentials::audit_certificates_revoked(
        &state,
        tenant_id,
        user.user_id(),
        client_ip(&http_req),
        id,
        certificates_revoked,
        "scim_deleted",
    )
    .await;
    flushed?;

    state
        .emit_webhook(tenant_id, "user.deleted", json!({ "id": id }))
        .await;

    Ok(HttpResponse::NoContent().finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_email_prefers_flagged_entry() {
        let emails = vec![
            ScimEmailInput {
                value: "a@x.com".into(),
                primary: Some(false),
            },
            ScimEmailInput {
                value: "b@x.com".into(),
                primary: Some(true),
            },
        ];
        assert_eq!(primary_email(&emails), Some("b@x.com".to_string()));
    }

    #[test]
    fn primary_email_falls_back_to_first() {
        let emails = vec![ScimEmailInput {
            value: "a@x.com".into(),
            primary: None,
        }];
        assert_eq!(primary_email(&emails), Some("a@x.com".to_string()));
    }

    #[test]
    fn primary_email_none_when_empty() {
        assert_eq!(primary_email(&[]), None);
    }

    #[test]
    fn start_index_and_count_clamp() {
        assert_eq!(start_index_to_offset(None), 0);
        assert_eq!(start_index_to_offset(Some(1)), 0);
        assert_eq!(start_index_to_offset(Some(0)), 0);
        assert_eq!(start_index_to_offset(Some(11)), 10);
        assert_eq!(clamp_count(None), 50);
        assert_eq!(clamp_count(Some(0)), 0);
        assert_eq!(clamp_count(Some(1000)), 200);
    }

    fn phone(value: &str, primary: Option<bool>) -> ScimPhoneInput {
        ScimPhoneInput {
            value: value.into(),
            primary,
            kind: None,
        }
    }

    fn address_input(locality: Option<&str>, primary: Option<bool>) -> ScimAddressInput {
        ScimAddressInput {
            formatted: None,
            street_address: None,
            locality: locality.map(str::to_owned),
            region: None,
            postal_code: None,
            country: None,
            primary,
            kind: None,
        }
    }

    // -----------------------------------------------------------------
    // `primary_phone` / `primary_address`
    //
    // `primary_email` has three tests; its two siblings had none, though all
    // three pick an entry the same way and all three feed the same create and
    // replace paths.
    // -----------------------------------------------------------------

    #[test]
    fn primary_phone_prefers_the_flagged_entry_and_falls_back_to_the_first() {
        assert_eq!(
            primary_phone(&[phone("+15550001", None), phone("+15550002", Some(true))]),
            Some("+15550002".to_string())
        );
        assert_eq!(
            primary_phone(&[phone("+15550001", None), phone("+15550002", None)]),
            Some("+15550001".to_string())
        );
        assert_eq!(primary_phone(&[]), None);
    }

    #[test]
    fn a_blank_phone_number_is_no_phone_number() {
        // Storing it would leave the record looking populated while holding
        // nothing, and `phone_number_verified_at` would then hang off a value
        // nobody can verify.
        assert_eq!(primary_phone(&[phone("   ", Some(true))]), None);
        assert_eq!(primary_phone(&[phone("", None)]), None);
    }

    #[test]
    fn primary_address_prefers_the_flagged_entry_and_trims_its_members() {
        let chosen = primary_address(&[
            address_input(Some("First"), None),
            address_input(Some("  Primary  "), Some(true)),
        ])
        .expect("a populated entry is an address");
        assert_eq!(chosen.locality.as_deref(), Some("Primary"));
    }

    #[test]
    fn an_address_with_nothing_in_it_is_not_an_address() {
        assert_eq!(primary_address(&[]), None);
        assert_eq!(primary_address(&[address_input(Some("   "), None)]), None);
        assert_eq!(primary_address(&[address_input(None, Some(true))]), None);
    }

    // -----------------------------------------------------------------
    // `user_patch_is_noop`
    //
    // The guard that decides whether `update` is called at all. Its doc
    // records what a gap here costs: `phone_number` and `address` were added
    // to `UpdateUser` and to the PATCH parser but not to this list, so a PATCH
    // setting only those answered 200, wrote nothing, and sent two OIDF
    // conformance modules chasing a UserInfo bug that did not exist. Four
    // release gates were examined before the missing line was found.
    //
    // A list is exactly the kind of thing that goes stale silently, so every
    // field it tracks is asserted individually rather than in one lump.
    // -----------------------------------------------------------------

    #[test]
    fn an_empty_update_is_a_noop() {
        assert!(user_patch_is_noop(&UpdateUser::default()));
    }

    #[test]
    fn every_field_the_guard_tracks_makes_a_patch_non_trivial() {
        let cases: Vec<(&str, UpdateUser)> = vec![
            (
                "username",
                UpdateUser {
                    username: Some("alice".into()),
                    ..Default::default()
                },
            ),
            (
                "email",
                UpdateUser {
                    email: Some("alice@example.com".into()),
                    ..Default::default()
                },
            ),
            (
                "status",
                UpdateUser {
                    status: Some(axiam_core::models::user::UserStatus::Inactive),
                    ..Default::default()
                },
            ),
            (
                "metadata",
                UpdateUser {
                    metadata: Some(serde_json::json!({"scim": {}})),
                    ..Default::default()
                },
            ),
            (
                "password_hash",
                UpdateUser {
                    password_hash: Some("hash".into()),
                    ..Default::default()
                },
            ),
            (
                "phone_number",
                UpdateUser {
                    phone_number: Some(Some("+15550001".into())),
                    ..Default::default()
                },
            ),
            (
                "address",
                UpdateUser {
                    address: Some(Some(Address {
                        formatted: None,
                        street_address: None,
                        locality: Some("Townsville".into()),
                        region: None,
                        postal_code: None,
                        country: None,
                    })),
                    ..Default::default()
                },
            ),
        ];

        for (field, update) in cases {
            assert!(
                !user_patch_is_noop(&update),
                "a PATCH setting only {field} must reach `update`; treating it as a \
                 no-op answers 200 and writes nothing"
            );
        }
    }

    #[test]
    fn erasing_a_field_is_not_a_noop_either() {
        // `Some(None)` is "write NULL" — the erasure a data subject asked for.
        // Reading it as "nothing to do" would answer 200 and keep the data.
        assert!(!user_patch_is_noop(&UpdateUser {
            phone_number: Some(None),
            ..Default::default()
        }));
        assert!(!user_patch_is_noop(&UpdateUser {
            address: Some(None),
            ..Default::default()
        }));
    }

    // -----------------------------------------------------------------
    // `apply_user_delta_metadata`
    // -----------------------------------------------------------------

    #[test]
    fn a_delta_touching_no_scim_name_field_leaves_metadata_alone() {
        // `None` means "do not write metadata at all", which is what keeps an
        // `active`-only PATCH from rewriting the SCIM blob it never mentioned.
        let delta = UserPatchDelta {
            active: Some(false),
            ..Default::default()
        };
        assert!(apply_user_delta_metadata(&delta).is_none());
    }

    #[test]
    fn each_scim_name_field_lands_in_the_metadata_blob() {
        let delta = UserPatchDelta {
            external_id: Some(Some("ext-1".into())),
            given_name: Some(Some("Ada".into())),
            family_name: Some(Some("Lovelace".into())),
            formatted: Some(Some("Ada Lovelace".into())),
            ..Default::default()
        };

        let metadata = apply_user_delta_metadata(&delta)
            .expect("a delta naming SCIM name fields must write metadata");

        assert_eq!(
            scim_metadata::get_str(&metadata, "externalId").as_deref(),
            Some("ext-1")
        );
        assert_eq!(
            scim_metadata::get_str(&metadata, "givenName").as_deref(),
            Some("Ada")
        );
        assert_eq!(
            scim_metadata::get_str(&metadata, "familyName").as_deref(),
            Some("Lovelace")
        );
        assert_eq!(
            scim_metadata::get_str(&metadata, "formatted").as_deref(),
            Some("Ada Lovelace")
        );
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::ScimUserWrite;
    use crate::patch::UserPatchDelta;

    /// TA-34: formatting a SCIM write shows no password.
    #[test]
    fn a_scim_write_shows_no_password() {
        let write: ScimUserWrite =
            serde_json::from_value(serde_json::json!({"userName": "u", "password": "S3CR3T"}))
                .unwrap();
        let delta = UserPatchDelta {
            password: Some("S3CR3T".into()),
            ..Default::default()
        };
        for text in [format!("{write:?}"), format!("{delta:?}")] {
            assert!(!text.contains("S3CR3T"), "prints a password");
        }
    }
}
