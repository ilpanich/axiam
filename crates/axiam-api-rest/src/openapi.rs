//! OpenAPI specification and Swagger UI configuration.

use utoipa::OpenApi;

use crate::handlers;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "AXIAM API",
        description = "Access eXtended Identity and Authorization Management — REST API",
        // Track the crate/workspace version automatically so the OpenAPI
        // `info.version` never drifts from Cargo.toml (axiam-api-rest inherits
        // `version.workspace = true`). Previously a hardcoded literal, which
        // silently drifted from the committed sdks/openapi.json on a version bump.
        version = env!("CARGO_PKG_VERSION"),
        license(name = "Apache-2.0"),
    ),
    paths(
        // Health
        crate::health::health,
        crate::health::ready,
        // R-6: `jobs` has carried a `#[utoipa::path]` annotation and a route
        // since T-129 and was never listed here — the same class of omission
        // contract 1.36 recorded for `/auth/me`, `/auth/password/change` and
        // `/admin/bootstrap`. It is the endpoint an operator alerts on to learn
        // that a GDPR-erasure or certificate-expiry sweep has stopped running,
        // and it existed in the server and in no generated document. T-213
        // relies on it being documented, because the document is where "not
        // routed at the edge" is stated for it.
        crate::health::jobs,
        // Bootstrap
        //
        // First-run only, and deliberately outside the §27 management
        // vocabulary (see `EXCLUDED_OPERATIONS` in
        // `scripts/gen-management-registry.py`) — but a documented endpoint all
        // the same, because an operator automating a first deployment has
        // nothing else to read.
        handlers::bootstrap::bootstrap,
        // Auth
        handlers::auth::login,
        handlers::opaque::opaque_register_start,
        handlers::opaque::opaque_login_start,
        handlers::opaque::opaque_login_finish,
        handlers::password_reset::reset_context,
        handlers::auth::logout,
        handlers::auth::refresh,
        // `me` and `password/change` carried `#[utoipa::path]` annotations from
        // the day they were written and were never listed here, so they existed
        // in the server and in no generated document. Every SDK therefore had
        // to hand-roll "who am I" and "change my password" — the two calls a
        // client makes before it makes any other — against a spec that did not
        // admit they existed.
        handlers::auth::me,
        handlers::auth::change_password,
        handlers::auth::enroll_mfa,
        handlers::auth::confirm_mfa,
        handlers::auth::verify_mfa,
        handlers::auth::setup_enroll_mfa,
        handlers::auth::setup_confirm_mfa,
        handlers::auth::reset_mfa,
        // MFA Methods
        handlers::mfa_methods::list_mfa_methods,
        handlers::mfa_methods::delete_mfa_method,
        handlers::sessions::list_sessions,
        // WebAuthn
        handlers::webauthn::start_registration,
        handlers::webauthn::finish_registration,
        handlers::webauthn::setup_start_registration,
        handlers::webauthn::setup_finish_registration,
        handlers::factor_proof::start_factor_step_up,
        handlers::webauthn::start_authentication,
        handlers::webauthn::finish_authentication,
        handlers::webauthn::start_discoverable_authentication,
        handlers::webauthn::finish_discoverable_authentication,
        // Organizations
        handlers::organizations::create,
        handlers::organizations::list,
        handlers::organizations::get,
        handlers::organizations::update,
        handlers::organizations::delete,
        // Tenants
        handlers::tenants::create,
        handlers::tenants::list,
        handlers::tenants::get,
        handlers::tenants::update,
        handlers::tenants::delete,
        handlers::tenants::export_audit,
        // Users
        handlers::users::create,
        handlers::users::list,
        handlers::users::get,
        handlers::users::update,
        handlers::users::delete,
        handlers::users::unlock,
        handlers::account_lock_reports::report_email_change,
        handlers::account_lock_reports::list,
        handlers::account_lock_reports::get,
        handlers::account_lock_reports::unlock,
        // Groups
        handlers::groups::create,
        handlers::groups::list,
        handlers::groups::get,
        handlers::groups::update,
        handlers::groups::delete,
        handlers::groups::add_member,
        handlers::groups::list_members,
        handlers::groups::remove_member,
        handlers::groups::add_service_account_member,
        handlers::groups::list_service_account_members,
        handlers::groups::remove_service_account_member,
        handlers::groups::list_service_account_groups,
        // Roles
        handlers::roles::create,
        handlers::roles::list,
        handlers::roles::get,
        handlers::roles::update,
        handlers::roles::delete,
        handlers::roles::assign_to_user,
        handlers::roles::unassign_from_user,
        handlers::roles::assign_to_group,
        handlers::roles::unassign_from_group,
        handlers::roles::list_users,
        handlers::roles::list_groups,
        handlers::roles::list_user_roles,
        handlers::roles::list_group_roles,
        handlers::roles::assign_to_service_account,
        handlers::roles::unassign_from_service_account,
        handlers::roles::list_service_accounts,
        handlers::roles::list_service_account_roles,
        // Permissions
        handlers::permissions::create,
        handlers::permissions::list,
        handlers::permissions::get,
        handlers::permissions::update,
        handlers::permissions::delete,
        handlers::permissions::grant_to_role,
        handlers::permissions::list_role_permissions,
        handlers::permissions::revoke_from_role,
        // Resources
        handlers::resources::create,
        handlers::resources::list,
        handlers::resources::get,
        handlers::resources::update,
        handlers::resources::delete,
        handlers::resources::list_children,
        handlers::resources::list_ancestors,
        // Scopes
        handlers::scopes::create,
        handlers::scopes::list,
        handlers::scopes::get,
        handlers::scopes::update,
        handlers::scopes::delete,
        // CA Certificates
        handlers::ca_certificates::generate,
        handlers::ca_certificates::import,
        handlers::ca_certificates::list,
        handlers::ca_certificates::get,
        handlers::ca_certificates::revoke,
        handlers::ca_certificates::set_mtls_trust_anchor,
        handlers::ca_certificates::migrate_custody,
        handlers::ca_certificates::generate_intermediate,
        handlers::ca_certificates::sign_intermediate_csr,
        handlers::ca_certificates::list_intermediates,
        // #565 — each issuing CA's certificate revocation list (public)
        handlers::crl::get_crl,
        // Certificates
        handlers::certificates::generate,
        handlers::certificates::sign_csr,
        handlers::certificates::list,
        handlers::certificates::get,
        handlers::certificates::revoke,
        handlers::certificates::bind,
        handlers::auth::device_auth,
        // PGP Keys
        handlers::pgp_keys::generate,
        handlers::pgp_keys::list,
        handlers::pgp_keys::get,
        handlers::pgp_keys::revoke,
        handlers::pgp_keys::sign_audit_batch,
        handlers::pgp_keys::encrypt,
        // Webhooks
        handlers::reactors::list_events,
        handlers::reactors::create,
        handlers::reactors::list,
        handlers::reactors::get,
        handlers::reactors::update,
        handlers::reactors::delete,
        handlers::webhooks::create,
        handlers::webhooks::list,
        handlers::webhooks::get,
        handlers::webhooks::update,
        handlers::webhooks::delete,
        // Audit Logs
        handlers::audit::list,
        handlers::audit::list_system,
        handlers::audit::verify,
        handlers::audit::verify_system,
        // GDPR — data-subject export (Art. 15) and erasure (Art. 17).
        // These four carried their `#[utoipa::path]` annotations from the day
        // they were written but were never listed here, so every export of this
        // document omitted them: absent from `sdks/openapi.json`, from the
        // served Swagger UI, and from anything generated off either.
        handlers::gdpr::request_account_export,
        handlers::gdpr::download_account_export,
        handlers::gdpr::request_account_delete,
        handlers::gdpr::cancel_account_delete,
        // GDPR Art. 7 consent (X7 G8 / W7) — the self-service list, and the
        // grant and withdrawal the consent screen drives.
        handlers::gdpr::list_own_consents,
        handlers::gdpr::get_oidc_consent_client,
        handlers::gdpr::grant_oidc_scope_consent,
        handlers::gdpr::withdraw_oidc_scope_consent,
        handlers::scim_tokens::create,
        handlers::scim_tokens::list,
        handlers::scim_tokens::revoke,
        // Service Accounts
        handlers::service_accounts::create,
        handlers::service_accounts::list,
        handlers::service_accounts::get,
        handlers::service_accounts::update,
        handlers::service_accounts::delete,
        handlers::service_accounts::rotate_secret,
        // OAuth2 Clients
        handlers::oauth2_clients::create,
        handlers::oauth2_clients::list,
        handlers::oauth2_clients::get,
        handlers::oauth2_clients::update,
        handlers::oauth2_clients::delete,
        // T21.4 — RFC 7591 initial access tokens (the admin half).
        handlers::dcr::create_registration_token,
        handlers::dcr::list_registration_tokens,
        handlers::dcr::revoke_registration_token,
        // OAuth2 Flow
        handlers::oauth2::authorize,
        handlers::oauth2::token,
        handlers::oauth2::revoke,
        handlers::oauth2::introspect,
        // Device Authorization Grant (RFC 8628, B2). The token-endpoint arm
        // of the grant is `oauth2::token` above — one path, selected by
        // `grant_type` — so only the two extra paths appear here.
        handlers::oauth2::device_authorization,
        handlers::oauth2::pushed_authorization_request,
        handlers::ciba::bc_authorize,
        // T21.4 / RFC 7591 §3.1 — dynamic client registration. Unauthenticated,
        // so I9 applies twice over: the path is in `PUBLIC_PATHS` and here, in
        // the same commit.
        handlers::dcr::register,
        handlers::dcr::read_registration,
        handlers::dcr::update_registration,
        handlers::dcr::delete_registration,
        handlers::oauth2::end_session,
        handlers::oauth2::end_session_at_cookie_path,
        handlers::oauth2::confirm_end_session_at_cookie_path,
        handlers::device::verify,
        handlers::device::decide,
        handlers::ciba_approval::list_requests,
        handlers::ciba_approval::get_request,
        handlers::ciba_approval::approve,
        handlers::ciba_approval::deny,
        // OIDC. `add_oauth_authorization_server_alias` (below) documents the
        // RFC 8414 `/.well-known/oauth-authorization-server` alias of this
        // same handler as its own path entry — it needs no listing here.
        handlers::oauth2::discovery,
        // T21.6 — the three per-tenant issuer discovery forms. Documented
        // unconditionally, exactly as `oauth2::revocations` is: whether a
        // deployment mounts them is `AXIAM__AUTH__TENANT_ISSUER_PATHS`, and a
        // capability statement that changed shape per deployment would be one
        // no SDK could vendor.
        //
        // Three annotated functions rather than one plus two cloned `PathItem`s
        // (the T21.1 alias trick below): these paths take a tenant PATH
        // parameter and no `tenant_id` query, so the discovery item is not the
        // item to clone. All three delegate to one body, which is what keeps
        // the documents identical — `tenant_path_discovery` in
        // `handlers::oauth2`.
        //
        // The eleven OAuth2 endpoints the `/t/{tenant_id}` scope re-bases are
        // deliberately NOT duplicated here. Documenting them would mean eleven
        // more `#[utoipa::path]`-annotated wrapper functions — a second copy of
        // every handler, which is the one thing T21.6 was specified not to do —
        // for paths whose only difference from the documented ones is a prefix
        // the issuer already states. `docs/deployment/README.md` says what that
        // prefix is; the discovery document a client actually reads names every
        // endpoint in full.
        handlers::oauth2::discovery_rfc8414_tenant_path,
        handlers::oauth2::discovery_oidc_tenant_path,
        handlers::oauth2::discovery_oidc_tenant_appended,
        handlers::oauth2::jwks,
        handlers::oauth2::revocations,
        handlers::oauth2::userinfo,
        // W7 — the POST method W6 added and could not document: annotating it
        // regenerates `sdks/openapi.json`, and W6's environment could not
        // build `--dump-openapi` (`protoc` absent ⇒ `axiam-api-grpc`'s build
        // script fails). It can here, and this wave regenerates the spec
        // anyway, so the gap §12 would otherwise have carried into W8 closes
        // for the price of one annotation.
        handlers::oauth2::userinfo_post,
        // UMA 2.0 (X2)
        handlers::uma::permission_request,
        handlers::uma::uma2_configuration,
        handlers::uma::register_resource_set,
        handlers::uma::read_resource_set,
        handlers::uma::update_resource_set,
        handlers::uma::delete_resource_set,
        handlers::uma::list_resource_sets,
        // Settings
        handlers::settings::get_org_settings,
        handlers::settings::set_org_settings,
        handlers::settings::get_tenant_settings,
        handlers::settings::set_tenant_settings,
        handlers::settings::get_tenant_override,
        handlers::settings::set_tenant_override,
        handlers::settings::delete_tenant_override,
        // Directory — LDAP / Active Directory identity source (G-3, T23.3.8)
        handlers::directory::get_directory,
        handlers::directory::set_directory,
        handlers::directory::update_directory,
        handlers::directory::delete_directory,
        handlers::directory::link_account,
        handlers::directory::get_sync_status,
        // SAML identity provider — service-provider registry and signing
        // credential (G-2, T23.2.5, CONTRACT §29). In every build (D-42).
        handlers::saml_admin::get_idp,
        handlers::saml_admin::list_service_providers,
        handlers::saml_admin::create_service_provider,
        handlers::saml_admin::get_service_provider,
        handlers::saml_admin::update_service_provider,
        handlers::saml_admin::delete_service_provider,
        handlers::saml_admin::parse_sp_metadata,
        handlers::saml_admin::list_idp_credentials,
        handlers::saml_admin::issue_idp_credential,
        handlers::saml_admin::promote_idp_credential,
        handlers::saml_admin::retire_idp_credential,
        // SSF stream registry (G-5, T23.5.2, CONTRACT §32).
        handlers::ssf_admin::list_streams,
        handlers::ssf_admin::create_stream,
        handlers::ssf_admin::get_stream,
        handlers::ssf_admin::update_stream,
        handlers::ssf_admin::delete_stream,
        // Outbound SCIM target registry (G-6, T23.6.4, CONTRACT §31).
        handlers::scim_targets::list_targets,
        handlers::scim_targets::create_target,
        handlers::scim_targets::get_target,
        handlers::scim_targets::update_target,
        handlers::scim_targets::delete_target,
        handlers::scim_targets::reconcile_target,
        // Network segments and RADIUS reply profiles (RADIUS Live profile, W6.3).
        handlers::network::list_segments,
        handlers::network::create_segment,
        handlers::network::get_segment,
        handlers::network::replace_segment,
        handlers::network::delete_segment,
        handlers::network::list_profiles,
        handlers::network::create_profile,
        handlers::network::get_profile,
        handlers::network::replace_profile,
        handlers::network::delete_profile,
        handlers::network::get_policy,
        handlers::network::replace_policy,
        handlers::network_decide::decide,
        // SSF 1.0 transmitter metadata and stream management API — the
        // receiver's protocol surface (G-5, T23.5.2, CONTRACT §32.6).
        handlers::ssf::ssf_configuration,
        handlers::ssf::ssf_configuration_tenant_path,
        handlers::ssf::get_stream_configuration,
        handlers::ssf::create_stream_refused,
        handlers::ssf::patch_stream_configuration,
        handlers::ssf::replace_stream_configuration,
        handlers::ssf::delete_stream_refused,
        handlers::ssf::get_stream_status,
        handlers::ssf::update_stream_status,
        handlers::ssf::request_verification,
        handlers::ssf::poll_events,
        // Email Config (FUNC-03 / D-13)
        handlers::email_config::get_org_email_config,
        handlers::email_config::set_org_email_config,
        handlers::email_config::delete_org_email_config,
        handlers::email_config::get_tenant_email_config,
        handlers::email_config::set_tenant_email_config,
        handlers::email_config::delete_tenant_email_config,
        handlers::email_config::test_org_email_config,
        handlers::email_config::test_tenant_email_config,
        handlers::email_templates::list_org_email_templates,
        handlers::email_templates::get_org_email_template,
        handlers::email_templates::set_org_email_template,
        handlers::email_templates::delete_org_email_template,
        handlers::email_templates::list_tenant_email_templates,
        handlers::email_templates::get_tenant_email_template,
        handlers::email_templates::set_tenant_email_template,
        handlers::email_templates::delete_tenant_email_template,
        // Federation
        handlers::federation::create,
        handlers::federation::list,
        handlers::federation::get,
        handlers::federation::update,
        handlers::federation::delete,
        handlers::federation_login::federation_callback_urls,
        handlers::federation::oidc_authorize,
        handlers::federation::oidc_callback,
        // SAML SP paths live in `SamlApiDoc` (feature-gated) and are merged in
        // by `api_doc()` when the `saml` feature is enabled.
        handlers::federation::list_user_links,
        handlers::federation::delete_link,
        // U-2b — linking a federated identity to an existing account.
        handlers::federation_account_links::list_my_links,
        handlers::federation_account_links::start_link,
        handlers::federation_account_links::complete_link,
        handlers::federation_account_links::start_native_link,
        handlers::federation_account_links::native_link,
        handlers::federation_link_step_up::start_step_up,
        handlers::federation_link_step_up::complete_step_up,
        // LINK-AT-SIGN-IN — linking a provider during a sign-in.
        handlers::federation_link_offer::describe_offer,
        handlers::federation_link_offer::decline_offer,
        handlers::federation_link_offer::complete_offer,
        handlers::federation_account_links::unlink,
        handlers::federation_account_links::create_invitation,
        // First-time SSO — public OIDC start/callback (FUNC-01 / D-12). The
        // SAML counterparts (saml_login_public, saml_acs_public) are
        // `#[cfg(feature = "saml")]` and documented in `SamlApiDoc` instead.
        handlers::federation::oidc_start_public,
        handlers::federation::oidc_callback_public,
        handlers::federation_login::list_providers_public,
        handlers::federation_login::oauth2_start_public,
        handlers::federation_login::oauth2_callback_public,
        handlers::federation_login::oidc_form_callback_public,
        handlers::federation_login::oidc_provider_form_callback_public,
        handlers::federation_login::sso_handoff_public,
        // Email Verification
        handlers::email_verification::verify_email,
        handlers::email_verification::resend_verification,
        handlers::email_verification::resend_own_verification,
        // Password Reset
        handlers::password_reset::request_reset,
        handlers::password_reset::confirm_reset,
        // Notification Rules
        handlers::notification_rules::create,
        handlers::notification_rules::list,
        handlers::notification_rules::get,
        handlers::notification_rules::update,
        handlers::notification_rules::delete,
        // Authz check — FND-04 REST authorization surface (same engine as gRPC, D-08)
        handlers::authz_check::check_access,
        handlers::authz_check::batch_check_access,
        // WebAuthn Attestation Policy (X3 wave 3)
        handlers::webauthn_policy::get_policy,
        handlers::webauthn_policy::set_policy,
        handlers::webauthn_policy::compliance_report,
        // FIDO MDS3 (X3 wave 3)
        handlers::mds::status,
        handlers::mds::refresh,
    ),
    components(schemas(
        // Health
        crate::health::HealthResponse,
        crate::health::ReadyResponse,
        // R-6, with `/health/jobs`. `JobStatus` is listed alongside its
        // envelope because it is the element type of `JobsHealthResponse::jobs`
        // and utoipa does not pull nested schemas in transitively from `paths`.
        crate::health::JobsHealthResponse,
        crate::health::RequestAuditHealth,
        crate::health::JobStatus,
        // Auth
        handlers::auth::LoginRequest,
        handlers::auth::LoginSuccessResponse,
        axiam_core::models::opaque::OpaqueRegisterStartRequest,
        axiam_core::models::opaque::OpaqueRegisterStartResponse,
        axiam_core::models::opaque::OpaqueLoginStartRequest,
        axiam_core::models::opaque::OpaqueLoginStartResponse,
        axiam_core::models::opaque::OpaqueLoginFinishRequest,
        axiam_core::models::opaque::OpaqueEnrollment,
        handlers::password_reset::ResetContextResponse,
        handlers::auth::MfaRequiredResponse,
        handlers::auth::RefreshRequest,
        handlers::auth::MfaConfirmRequest,
        handlers::auth::StepUpRequest,
        handlers::factor_proof::FactorProof,
        handlers::auth::MfaVerifyRequest,
        handlers::auth::MfaEnrollResponse,
        handlers::auth::MfaConfirmResponse,
        handlers::auth::MfaSetupRequiredResponse,
        handlers::auth::MfaSetupEnrollRequest,
        handlers::auth::MfaSetupConfirmRequest,
        // WebAuthn
        handlers::webauthn::StartRegistrationResponse,
        handlers::webauthn::FinishRegistrationRequest,
        handlers::webauthn::SetupRegisterStartRequest,
        handlers::webauthn::SetupRegisterFinishRequest,
        handlers::webauthn::CredentialResponse,
        handlers::webauthn::StartAuthenticationRequest,
        handlers::webauthn::StartDiscoverableAuthenticationRequest,
        handlers::webauthn::StartAuthenticationResponse,
        handlers::webauthn::FinishAuthenticationRequest,
        handlers::webauthn::WebauthnLoginResponse,
        axiam_core::models::webauthn_credential::WebauthnCredentialType,
        // MFA Methods
        handlers::mfa_methods::MfaMethodResponse,
        handlers::sessions::SessionResponse,
        axiam_core::models::mfa_method::MfaMethodType,
        // Organizations
        axiam_core::models::organization::Organization,
        axiam_core::models::organization::CreateOrganization,
        axiam_core::models::organization::UpdateOrganization,
        // Tenants
        axiam_core::models::tenant::Tenant,
        axiam_core::models::tenant::TenantStatus,
        axiam_core::models::tenant::CreateTenant,
        axiam_core::models::tenant::UpdateTenant,
        handlers::tenants::CreateTenantRequest,
        // Users
        axiam_core::models::user::User,
        axiam_core::models::user::UserStatus,
        axiam_core::models::user::CreateUser,
        axiam_core::models::user::UpdateUser,
        handlers::users::CreateUserRequest,
        handlers::users::UpdateUserRequest,
        handlers::users::UserResponse,
        handlers::account_lock_reports::ReportEmailChangeRequest,
        handlers::account_lock_reports::ReportEmailChangeResponse,
        handlers::account_lock_reports::UnlockRequest,
        handlers::account_lock_reports::UnlockResponse,
        axiam_core::models::account_lock_report::AccountLockReport,
        axiam_core::models::account_lock_report::AccountLockReportStatus,
        axiam_core::models::account_lock_report::AddressChange,
        axiam_core::models::account_lock_report::UnlockOutcome,
        // Groups
        axiam_core::models::group::Group,
        axiam_core::models::group::CreateGroup,
        axiam_core::models::group::UpdateGroup,
        handlers::groups::CreateGroupRequest,
        handlers::groups::AddMemberRequest,
        handlers::groups::AddServiceAccountMemberRequest,
        // Roles
        axiam_core::models::role::Role,
        axiam_core::models::role::CreateRole,
        axiam_core::models::role::UpdateRole,
        axiam_core::models::role::RoleAssignment,
        handlers::roles::CreateRoleRequest,
        handlers::roles::AssignRoleToUserRequest,
        handlers::roles::AssignRoleToGroupRequest,
        handlers::roles::AssignRoleToServiceAccountRequest,
        handlers::roles::RoleServiceAccountAssignment,
        handlers::roles::RoleUserAssignment,
        handlers::roles::RoleGroupAssignment,
        handlers::roles::UserRoleAssignment,
        handlers::roles::UserRoleSource,
        // Permissions
        axiam_core::models::permission::Permission,
        axiam_core::models::permission::CreatePermission,
        axiam_core::models::permission::UpdatePermission,
        axiam_core::models::permission::PermissionGrant,
        crate::handlers::permissions::ResolvedPermissionGrant,
        crate::handlers::ca_certificates::SetMtlsTrustAnchor,
        crate::handlers::ca_certificates::MtlsTrustAnchorResponse,
        crate::handlers::ca_certificates::MigrateCustodyResponse,
        crate::handlers::crl::DerCrl,
        crate::handlers::gdpr::AccountExportFile,
        crate::handlers::tenants::AuditExportFile,
        crate::handlers::permissions::GrantedScope,
        handlers::permissions::CreatePermissionRequest,
        handlers::permissions::GrantPermissionRequest,
        // Resources
        axiam_core::models::resource::Resource,
        axiam_core::models::resource::CreateResource,
        axiam_core::models::resource::UpdateResource,
        handlers::resources::CreateResourceRequest,
        // Scopes
        axiam_core::models::scope::Scope,
        axiam_core::models::scope::CreateScope,
        axiam_core::models::scope::UpdateScope,
        handlers::scopes::CreateScopeRequest,
        // Service Accounts
        axiam_core::models::service_account::ServiceAccount,
        axiam_core::models::service_account::CreateServiceAccount,
        axiam_core::models::service_account::UpdateServiceAccount,
        handlers::service_accounts::CreateServiceAccountRequest,
        handlers::service_accounts::ServiceAccountResponse,
        handlers::service_accounts::ServiceAccountCreatedResponse,
        handlers::service_accounts::RotateSecretResponse,
        // CA Certificates
        axiam_core::models::certificate::CaCertificate,
        axiam_core::models::certificate::ImportCaCertificate,
        axiam_core::models::certificate::CreateCaCertificate,
        axiam_core::models::certificate::GeneratedCaCertificate,
        axiam_core::models::certificate::CreateIntermediateCa,
        axiam_core::models::certificate::SignIntermediateCsr,
        handlers::ca_certificates::CreateIntermediateCaRequest,
        handlers::ca_certificates::SignIntermediateCsrRequest,
        axiam_core::models::certificate::CertificateStatus,
        axiam_core::models::certificate::KeyAlgorithm,
        // Certificates
        axiam_core::models::certificate::Certificate,
        axiam_core::models::certificate::CreateCertificate,
        axiam_core::models::certificate::SignCertificateCsr,
        handlers::certificates::SignCertificateCsrRequest,
        axiam_core::models::certificate::GeneratedCertificate,
        axiam_core::models::certificate::CertificateType,
        axiam_core::models::certificate::BindCertificate,
        axiam_core::models::scim_token::ScimTokenStatus,
        handlers::scim_tokens::CreateScimTokenRequest,
        handlers::scim_tokens::ScimTokenResponse,
        handlers::scim_tokens::CreateScimTokenResponse,
        axiam_core::models::certificate::CertificateBinding,
        axiam_core::models::certificate::DeviceAuthResponse,
        // PGP Keys
        axiam_core::models::pgp_key::PgpKey,
        axiam_core::models::pgp_key::CreatePgpKey,
        axiam_core::models::pgp_key::GeneratedPgpKey,
        axiam_core::models::pgp_key::PgpKeyPurpose,
        axiam_core::models::pgp_key::PgpKeyStatus,
        axiam_core::models::pgp_key::PgpKeyAlgorithm,
        axiam_core::models::pgp_key::SignedAuditBatch,
        axiam_core::models::pgp_key::SignAuditBatchRequest,
        axiam_core::models::pgp_key::EncryptedExport,
        axiam_core::models::pgp_key::EncryptRequest,
        // Audit
        axiam_core::models::audit::AuditLogEntry,
        axiam_core::models::audit::ActorType,
        axiam_core::models::audit::AuditOutcome,
        axiam_core::models::audit::AuditVerification,
        axiam_core::models::audit::AuditFinding,
        axiam_core::models::audit::AuditFindingKind,
        axiam_core::models::audit::AuditChainHead,
        // Webhooks
        axiam_core::models::webhook::RetryPolicy,
        handlers::webhooks::CreateWebhookRequest,
        handlers::webhooks::UpdateWebhookRequest,
        handlers::webhooks::WebhookResponse,
        // OAuth2 Clients
        handlers::oauth2_clients::CreateOAuth2ClientRequest,
        handlers::oauth2_clients::UpdateOAuth2ClientRequest,
        handlers::oauth2_clients::OAuth2ClientResponse,
        handlers::oauth2_clients::OAuth2ClientCreatedResponse,
        // T21.4 / D5 — the provenance discriminator the client read API
        // echoes, and the registration mode the settings API takes.
        axiam_core::models::oauth2_client::ManagedBy,
        axiam_core::models::settings::DynamicRegistrationMode,
        // T21.5 — the nested CIMD posture, referenced by both settings DTOs.
        axiam_core::models::settings::CimdPolicy,
        // T21.4 — the RFC 7591 request, response and error shapes, plus the
        // two initial-access-token DTOs. The first two live in `axiam-oauth2`
        // beside the validation that produces them.
        axiam_oauth2::dcr::RegistrationRequest,
        axiam_oauth2::dcr::RegistrationResponse,
        handlers::dcr::DcrErrorResponse,
        handlers::dcr::CreateRegistrationTokenRequest,
        handlers::dcr::RegistrationTokenResponse,
        handlers::dcr::CreateRegistrationTokenResponse,
        // Federation
        handlers::federation::CreateFederationConfigRequest,
        handlers::federation::UpdateFederationConfigRequest,
        handlers::federation::FederationConfigResponse,
        // X4 — external-IdP token-exchange trust.
        handlers::federation::TokenExchangeTrustRequest,
        handlers::federation::TokenExchangeTrustResponse,
        // G-A — native sign-in trust.
        handlers::federation::NativeLoginTrustRequest,
        handlers::federation::NativeLoginTrustResponse,
        handlers::federation::OidcAuthorizeRequest,
        handlers::federation::OidcCallbackRequest,
        handlers::federation::OidcCallbackResponse,
        // SAML SP schemas live in `SamlApiDoc` (feature-gated).
        handlers::federation::FederationLinkResponse,
        handlers::federation_account_links::LinkedProviderResponse,
        handlers::federation_account_links::LinkableProviderResponse,
        handlers::federation_account_links::MyFederationLinksResponse,
        handlers::federation_account_links::StartFederationLinkRequest,
        handlers::federation_account_links::StartFederationLinkResponse,
        handlers::federation_account_links::CompleteFederationLinkRequest,
        handlers::federation_link_step_up::LinkStepUpKind,
        handlers::federation_link_step_up::FirstPassword,
        handlers::federation_link_step_up::StartLinkStepUpRequest,
        handlers::federation_link_step_up::CompleteLinkStepUpRequest,
        handlers::federation_link_step_up::LinkStepUpResponse,
        handlers::federation_link_offer::LinkOfferConflictResponse,
        handlers::federation_link_offer::LinkOfferRequest,
        handlers::federation_link_offer::LinkOfferResponse,
        handlers::federation_link_offer::CompleteLinkOfferRequest,
        handlers::federation_account_links::FederationLinkResultResponse,
        handlers::federation_account_links::StartNativeFederationLinkRequest,
        handlers::federation_account_links::StartNativeFederationLinkResponse,
        handlers::federation_account_links::NativeFederationLinkRequest,
        handlers::federation_account_links::UnlinkFederationLinkRequest,
        handlers::federation_account_links::CreateFederationLinkInvitationRequest,
        handlers::federation_account_links::FederationLinkInvitationResponse,
        handlers::federation_login::PublicFederationProvider,
        handlers::federation_login::PublicFederationProvidersResponse,
        handlers::federation_login::FederationCallbackUrlsResponse,
        handlers::federation_login::OAuth2StartRequest,
        handlers::federation_login::OAuth2StartResponse,
        handlers::federation_login::OAuth2CallbackRequest,
        handlers::federation_login::SsoHandoffRequest,
        axiam_core::models::federation::FederationProtocol,
        // OAuth2 Flow
        handlers::oauth2::OAuth2ErrorResponse,
        axiam_oauth2::token::TokenResponse,
        axiam_oauth2::token::RevokeRequest,
        axiam_oauth2::token::IntrospectRequest,
        axiam_oauth2::token::IntrospectionResponse,
        axiam_oauth2::token::TokenRequest,
        // Device Authorization Grant (RFC 8628, B2)
        axiam_oauth2::device_service::DeviceAuthorizationRequest,
        axiam_oauth2::ciba::BackchannelAuthenticationRequest,
        axiam_oauth2::ciba::BackchannelAuthenticationResponse,
        axiam_core::models::ciba::CibaDeliveryMode,
        axiam_core::models::ciba::CibaPingNotification,
        axiam_oauth2::device_service::DeviceAuthorizationResponse,
        handlers::oauth2::PushedAuthorizationRequest,
        handlers::oauth2::PushedAuthorizationResponse,
        handlers::device::VerifyResponse,
        handlers::device::DecideRequest,
        handlers::device::DecideResponse,
        handlers::ciba_approval::CibaApprovalPage,
        handlers::ciba_approval::CibaPendingList,
        handlers::ciba_approval::CibaDecisionBody,
        handlers::ciba_approval::CibaDecisionResponse,
        handlers::ciba_approval::CibaStepUpRequired,
        // Token Exchange (RFC 8693, B3). The request rides on `TokenRequest`
        // at `POST /oauth2/token`; these are the projected shape and the
        // distinct response body, both of which an SDK generator needs.
        axiam_oauth2::token_exchange::TokenExchangeRequest,
        axiam_oauth2::token_exchange::TokenExchangeResponse,
        // UMA 2.0 (X2). The ticket grant's request rides on `TokenRequest` at
        // `POST /oauth2/token` — the `ticket` / `claim_token` fields — so only
        // the Protection API's own bodies and the discovery document are
        // distinct shapes an SDK generator needs.
        axiam_core::models::uma::RequestedPermission,
        axiam_core::models::uma::RptPermission,
        handlers::uma::PermissionRequestBody,
        handlers::uma::PermissionTicketResponse,
        handlers::uma::Uma2Configuration,
        handlers::uma::ResourceSet,
        // OIDC
        axiam_oauth2::oidc::OidcDiscoveryDocument,
        // RFC 8705 §5. Registered explicitly because it is reachable only as an
        // optional field of the document above, and utoipa emits a `$ref` to a
        // component it was never told to generate — the spec would validate as
        // JSON and dangle for every generator the eleven SDKs run.
        axiam_oauth2::oidc::MtlsEndpointAliases,
        axiam_oauth2::oidc::JwksDocument,
        handlers::oauth2::RevocationFeedDocument,
        axiam_oauth2::oidc::Jwk,
        axiam_oauth2::oidc::UserInfoResponse,
        handlers::oauth2::UserInfoPostForm,
        // W7 — the `address` claim's structure, referenced by
        // `UserInfoResponse`. Without it the spec would name a schema it does
        // not define, which is the one shape of drift the digest gate cannot
        // catch by itself.
        axiam_core::models::user::Address,
        handlers::gdpr::ConsentView,
        handlers::gdpr::GrantScopeConsent,
        handlers::gdpr::ConsentClientInfo,
        // Settings
        axiam_core::models::settings::SecuritySettings,
        axiam_core::models::settings::SetOrgSettings,
        axiam_core::models::settings::TenantSettingsOverride,
        axiam_core::models::settings::SettingsScope,
        axiam_core::models::settings::PasswordPolicy,
        axiam_core::models::settings::MfaPolicy,
        axiam_core::models::settings::LockoutPolicy,
        axiam_core::models::settings::TokenPolicy,
        axiam_core::models::settings::EmailVerificationPolicy,
        axiam_core::models::settings::CertificatePolicy,
        axiam_core::models::settings::NotificationPolicy,
        // Directory (G-3, T23.3.8). The component names are the ones CONTRACT
        // §30.1 pins and the registry's `sensitive_request_fields` names.
        axiam_core::models::directory::DirectoryConfig,
        axiam_core::models::directory::DirectoryKind,
        axiam_core::models::directory::UserAttributeMap,
        axiam_core::models::directory::GroupMapping,
        handlers::directory::SetDirectoryConfig,
        handlers::directory::UpdateDirectoryConfig,
        handlers::directory::LinkDirectoryAccount,
        handlers::directory::DirectoryLinkResult,
        handlers::directory::DirectorySyncStatus,
        // SAML registry (G-2, T23.2.5). The component names are the ones CONTRACT
        // §29.1 pins.
        axiam_core::models::saml_sp::SamlServiceProvider,
        axiam_core::models::saml_sp::SamlServiceProviderInput,
        axiam_core::models::saml_sp::AcsEndpoint,
        axiam_core::models::saml_sp::AttributeMapping,
        axiam_core::models::saml_sp::AttributeSource,
        axiam_core::models::saml_sp::NameIdFormat,
        axiam_core::models::saml_sp::SamlBinding,
        handlers::saml_admin::SamlIdpInfo,
        handlers::saml_admin::SamlIdpCredential,
        handlers::saml_admin::SamlIdpCredentialStatus,
        handlers::saml_admin::SamlIdpCredentialPromotion,
        handlers::saml_admin::SamlIdpSlot,
        handlers::saml_admin::IssueSamlIdpCredential,
        handlers::saml_admin::ParseSamlSpMetadata,
        handlers::saml_admin::SamlSpMetadataDraft,
        // SSF (G-5, T23.5.2). The component names are the ones CONTRACT §32
        // pins.
        handlers::ssf_admin::SsfStream,
        handlers::ssf_admin::SsfStreamInput,
        handlers::scim_targets::ScimTargetResponse,
        handlers::scim_targets::ScimTargetInput,
        handlers::scim_targets::ScimTargetDeliveryState,
        handlers::scim_targets::ScimReconcileAccepted,
        handlers::network::NetworkSegmentResponse,
        handlers::network::CreateNetworkSegmentRequest,
        handlers::network::ReplaceNetworkSegmentRequest,
        handlers::network::CreateReplyProfileRequest,
        handlers::network::ReplaceReplyProfileRequest,
        handlers::network::NetworkPolicyResponse,
        handlers::network::ReplaceNetworkPolicyRequest,
        handlers::network::NetworkConflictResponse,
        handlers::network::NetworkConflictReason,
        axiam_core::models::network::NetworkSegmentKind,
        axiam_core::models::network::ReplyProfile,
        handlers::network_decide::NetworkDecisionRequest,
        handlers::network_decide::NetworkDecisionResponse,
        axiam_core::models::radius_reply::RenderedReply,
        axiam_core::models::radius_reply::ReplyAttribute,
        axiam_core::models::radius_reply::ReplyValue,
        axiam_core::models::radius_reply::ReplyProfileInput,
        axiam_core::models::radius_reply::TerminationAction,
        axiam_core::models::radius_reply::ServiceType,
        axiam_core::models::scim_target::ScimTargetAuth,
        axiam_core::models::scim_target::ScimTargetScope,
        axiam_core::models::scim_target::UserNameSource,
        axiam_core::models::scim_target::DeprovisionPolicy,
        axiam_core::models::ssf::SsfEventType,
        axiam_core::models::ssf::SsfDeliveryMethod,
        axiam_core::models::ssf::SsfStreamStatus,
        axiam_core::models::ssf::SsfStatusActor,
        axiam_core::models::ssf::SsfSubjectFormat,
        axiam_oauth2::ssf::SsfConfiguration,
        axiam_oauth2::ssf::SsfAuthorizationScheme,
        axiam_oauth2::ssf::SsfStreamConfiguration,
        axiam_oauth2::ssf::SsfDeliveryView,
        axiam_oauth2::ssf::ReceiverStreamUpdate,
        axiam_oauth2::ssf::ReceiverDelivery,
        handlers::ssf::SsfStreamStatusView,
        handlers::ssf::SsfStatusUpdate,
        handlers::ssf::SsfVerificationRequest,
        handlers::ssf::SsfPollRequest,
        handlers::ssf::SsfSetError,
        handlers::ssf::SsfPollResponse,
        // Email Config (FUNC-03 / D-13)
        axiam_core::models::email::EmailConfig,
        axiam_core::models::email::EmailConfigOverride,
        axiam_core::models::email::SetOrgEmailConfig,
        handlers::email_config::EmailTestResult,
        handlers::email_templates::EmailTemplateView,
        handlers::email_templates::SetEmailTemplateRequest,
        handlers::email_templates::TemplateSource,
        axiam_core::models::email_template::TemplateKind,
        axiam_core::models::email::ProviderConfig,
        axiam_core::models::email::SmtpConfig,
        axiam_core::models::email::ApiProviderConfig,
        axiam_core::models::email::EmailProviderKind,
        // First-time SSO — public OIDC start/callback (FUNC-01 / D-12)
        handlers::federation::OidcStartRequest,
        handlers::federation::OidcStartResponse,
        handlers::federation::OidcPublicCallbackRequest,
        handlers::federation::SsoLoginSuccessResponse,
        // Email Verification
        handlers::email_verification::VerifyEmailRequest,
        handlers::email_verification::ResendVerificationRequest,
        // Password Reset
        handlers::password_reset::RequestResetBody,
        handlers::password_reset::ConfirmResetBody,
        // Notification Rules
        handlers::notification_rules::CreateNotificationRuleRequest,
        handlers::notification_rules::UpdateNotificationRuleRequest,
        handlers::notification_rules::NotificationRuleResponse,
        axiam_core::models::notification_rule::NotificationRule,
        axiam_core::models::notification_rule::NotificationEventType,
        // Authz check (FND-04)
        handlers::authz_check::CheckAccessBody,
        handlers::authz_check::CheckAccessResponse,
        handlers::authz_check::BatchCheckAccessBody,
        handlers::authz_check::BatchCheckAccessResponse,
        // Pagination
        axiam_core::repository::Pagination,
        // WebAuthn Attestation Policy (X3 wave 3)
        axiam_core::models::webauthn_policy::WebauthnAttestationPolicy,
        axiam_core::models::webauthn_policy::AttestationMode,
        axiam_core::models::webauthn_policy::UnknownAaguidAction,
        axiam_core::models::webauthn_policy::AttestationDenyReason,
        axiam_core::models::mds::CertificationLevel,
        handlers::webauthn_policy::PolicyResponse,
        handlers::webauthn_policy::ComplianceReportEntry,
        // FIDO MDS3 (X3 wave 3)
        handlers::mds::MdsStatusResponse,
        handlers::mds::MdsRefreshOutcome,
    )),
    tags(
        (name = "health", description = "Health and readiness probes"),
        (name = "auth", description = "Authentication — login, logout, refresh, MFA"),
        (name = "webauthn", description = "WebAuthn passkey registration and authentication"),
        (name = "organizations", description = "Organization management"),
        (name = "tenants", description = "Tenant management"),
        (name = "users", description = "User management"),
        (name = "groups", description = "Group management and membership"),
        (name = "roles", description = "Role management and assignment"),
        (name = "permissions", description = "Permission management and grants"),
        (name = "resources", description = "Resource management and hierarchy"),
        (name = "scopes", description = "Scope management (sub-resource permissions)"),
        (name = "ca-certificates", description = "CA certificate management"),
        (name = "certificates", description = "Tenant certificate lifecycle"),
        (name = "pki", description = "Public PKI distribution — each issuing CA's certificate revocation list, unauthenticated (RFC 5280 §5)"),
        (name = "pgp-keys", description = "OpenPGP key management and audit signing"),
        (name = "audit", description = "Audit log queries"),
        (name = "webhooks", description = "Webhook registration and management"),
        (name = "service-accounts", description = "Service account management"),
        (name = "oauth2-clients", description = "OAuth2 client registration and management"),
        (name = "oauth2", description = "OAuth2 authorization and token endpoints"),
        (name = "oidc", description = "OpenID Connect discovery, JWKS, and UserInfo"),
        (name = "settings", description = "Organization and tenant security settings"),
        (name = "email-config", description = "Organization and tenant email provider configuration"),
        (name = "email-templates", description = "Organization and tenant mail templates"),
        (name = "saml", description = "SAML 2.0 identity provider — service-provider registry, SP metadata import and the IdP signing credential (CONTRACT §29)"),
        (name = "ssf", description = "Shared Signals Framework transmitter — the registry of SSF streams a tenant administrator manages (CONTRACT §32)"),
        (name = "scim-targets", description = "Outbound SCIM provisioning — the registry of downstream SCIM 2.0 service providers a tenant administrator manages, with each target's delivery state (CONTRACT §31)"),
        (name = "network", description = "Network segments and RADIUS reply profiles — the reserved /network subtree of the resource tree and the typed reply profile each segment owns (RADIUS Live profile, claude_dev/radius-reply-profile-design.md)"),
        (name = "ssf-receiver", description = "Shared Signals Framework 1.0 — transmitter metadata and the stream management API a receiver calls with its client-credentials token (CONTRACT §32.6)"),
        (name = "directory", description = "Tenant LDAP / Active Directory identity source — configuration, account linking and sync status (CONTRACT §30)"),
        (name = "federation", description = "OIDC and SAML federation with external IdPs"),
        (name = "federation-sso", description = "First-time SSO — public OIDC/SAML start and callback endpoints"),
        (name = "notification_rules", description = "Notification rule management"),
        (name = "authz", description = "Authorization check (FND-04 REST surface)"),
        (name = "webauthn-policy", description = "Tenant WebAuthn attestation policy and compliance reporting (X3)"),
        (name = "mds", description = "FIDO Alliance Metadata Service (MDS3) ingestion admin (X3)"),
        (name = "gdpr", description = "Data-subject export (Art. 15) and erasure (Art. 17)"),
    ),
    modifiers(&SecurityAddon, &TokenClientIpAddon),
)]
pub struct ApiDoc;

/// SAML SP paths and schemas, compiled only with the `saml` feature.
///
/// Kept separate from [`ApiDoc`] because utoipa's `paths()`/`schemas()` macro
/// arguments can't be `#[cfg]`-gated individually. [`api_doc`] merges this into
/// the main document when the feature is on.
#[cfg(feature = "saml")]
#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::federation::saml_authn_request,
        handlers::federation::saml_acs,
        handlers::federation::saml_metadata,
        // First-time SSO — public SAML login/ACS (FUNC-01 / D-12).
        handlers::federation::saml_login_public,
        handlers::federation::saml_acs_public,
        // The form-encoded ACS a real IdP posts to (the JSON sibling above is
        // the SDK-facing one).
        handlers::federation_login::saml_acs_form_public,
    ),
    components(schemas(
        handlers::federation::SamlAuthnRequestRequest,
        handlers::federation::SamlAuthnRequestResponse,
        handlers::federation::SamlAcsRequest,
        handlers::federation::SamlMetadataQuery,
        handlers::federation::SamlLoginRequest,
        handlers::federation::SamlLoginResponse,
        handlers::federation::SamlAcsPublicRequest,
    ))
)]
struct SamlApiDoc;

/// Build the full OpenAPI document, merging in the SAML SP endpoints when the
/// `saml` feature is enabled. Use this instead of `ApiDoc::openapi()` directly.
pub fn api_doc() -> utoipa::openapi::OpenApi {
    let doc = ApiDoc::openapi();
    #[cfg(feature = "saml")]
    let doc = doc.merge_from(SamlApiDoc::openapi());
    let mut doc = doc;
    add_oauth_authorization_server_alias(&mut doc);
    stamp_spec_digest(doc)
}

/// Documents `GET /.well-known/oauth-authorization-server` (T21.1) by cloning
/// the already-generated `PathItem` for `/.well-known/openid-configuration`
/// rather than hand-writing a second `#[utoipa::path]` annotation on a second
/// handler. `server.rs` routes both paths to the literal same
/// `handlers::oauth2::discovery` function, so the two are one operation with
/// two conventional entry points — a second annotation could drift from the
/// first (a changed summary, an added parameter) in a way the compiler would
/// never catch, where cloning the generated item cannot.
///
/// Missing the source entry is a bug in `ApiDoc::paths(..)`, not something
/// this function can recover from, so it is deliberately silent rather than
/// panicking: `docs-ci.yml`'s OpenAPI parse-check and the digest test in this
/// module already fail loudly if `ApiDoc` stops documenting discovery at all.
fn add_oauth_authorization_server_alias(doc: &mut utoipa::openapi::OpenApi) {
    if let Some(discovery_item) = doc
        .paths
        .paths
        .get("/.well-known/openid-configuration")
        .cloned()
    {
        doc.paths.paths.insert(
            "/.well-known/oauth-authorization-server".to_string(),
            discovery_item,
        );
    }
}

/// The extension key carrying the specification's content digest.
///
/// `x-`-prefixed, which is what the OpenAPI specification reserves for extensions, so a
/// validator and a code generator both ignore it.
pub const SPEC_DIGEST_KEY: &str = "x-axiam-spec-digest";

/// Stamp `info.x-axiam-spec-digest` with a SHA-256 over this document's own content.
///
/// **Why `info.version` is not enough.** It tracks `CARGO_PKG_VERSION`, which is the
/// release version — it moves when a release is cut, not when a path is added. Two builds
/// can therefore describe genuinely different APIs under the same string, and they have:
/// `main` and a release branch both reported `1.0.0-alpha44` while differing by two paths
/// (`ca-certificates/{id}/migrate-custody` and `.../mtls-trust-anchor`). A consumer pinning
/// on `info.version` — an SDK deciding whether to regenerate, a gateway caching a spec, a
/// contract test asserting it is current — could not tell those exports apart, and nothing
/// in the document let it.
///
/// The version keeps its meaning: it is the API's semantic version, and consumers should
/// keep reading it as one. This is the other question — "is this the same document?" —
/// answered separately and exactly.
///
/// **`info.version` is inside the digest**, so a release bump changes it even when no path
/// did. Deliberate: "same document" is checkable, where "same API" would need an argument
/// about whether a description, a tag or an example counts. A consumer wanting the narrower
/// question can compare the members they care about.
///
/// Computed over the document with this field ABSENT, so the digest is a function of the
/// spec's content rather than of itself, and so re-stamping an already-stamped document is
/// idempotent.
fn stamp_spec_digest(mut doc: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {
    use sha2::{Digest, Sha256};

    // Absent, not empty: an empty `extensions` map serializes as no key at all here (the
    // field is `Option` and flattened), but clearing it explicitly is what makes the digest
    // computed below independent of whatever was there before.
    doc.info.extensions = None;

    let canonical = serde_json::to_vec(&doc).expect("OpenAPI serialization failed");
    let digest = hex::encode(Sha256::digest(&canonical));

    // Exactly one extension, deliberately. `Extensions` is a flattened `HashMap`, whose
    // iteration order is not stable across runs, so two or more entries here would make the
    // serialized bytes vary between builds — and the SDK OpenAPI drift gate compares them
    // byte for byte. A second extension needs an ordered map first.
    doc.info.extensions = Some(
        utoipa::openapi::extensions::ExtensionsBuilder::new()
            .add(SPEC_DIGEST_KEY, format!("sha256:{digest}"))
            .build(),
    );
    doc
}

/// Adds `axiam_client_ip` to the body of `POST /oauth2/token` (H-149).
///
/// The handler reads it apart from [`axiam_oauth2::token::TokenRequest`]
/// (`handlers::oauth2::TokenForm`), so the derived schema does not have it.
struct TokenClientIpAddon;

impl utoipa::Modify for TokenClientIpAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{Object, Schema, SchemaType, Type};
        use utoipa::openapi::{ObjectBuilder, RefOr};

        let components = openapi.components.get_or_insert_with(Default::default);
        if let Some(RefOr::T(Schema::Object(request))) = components.schemas.get_mut("TokenRequest")
        {
            let parameter: Object = ObjectBuilder::new()
                .schema_type(SchemaType::from_iter([Type::String, Type::Null]))
                .description(Some(
                    "Token exchange only: the end user's IPv4 or IPv6 address as the calling \
                     backend saw it, with no port and no list. Recorded as \
                     `client_ip_unverified` in audit and reactor events; no decision uses it. \
                     A malformed or repeated value is `invalid_request`. Other grants ignore it.",
                ))
                .build();
            request.properties.insert(
                axiam_oauth2::token_exchange::CLIENT_IP_PARAMETER.into(),
                RefOr::T(Schema::Object(parameter)),
            );
        }
    }
}

/// Adds the two Bearer JWT security schemes to the OpenAPI spec.
///
/// Both are the same HTTP mechanism; they differ in who may hold the token,
/// which is the `aud` claim. An operation that admits a service account lists
/// both as alternatives, so the document says which routes a machine may call
/// rather than leaving it to the prose (S-9, D-5). `bearer` alone means a
/// person.
struct SecurityAddon;

impl utoipa::Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};

        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "An AXIAM access token issued to a user (`aud` = `axiam:user`), \
                         from the `axiam_access` cookie or the `Authorization` header.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            SERVICE_ACCOUNT_SECURITY_SCHEME,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "An AXIAM access token issued to a service account \
                         (`aud` = `axiam:m2m`, `sub_kind` = `service_account`), from \
                         client credentials or the mTLS device login. Accepted only \
                         by the operations that list this scheme — the management \
                         families resources, scopes, permissions, roles, groups, \
                         service accounts, certificates and webhooks, and the \
                         authorization checks — and authorized there by the roles \
                         assigned to the account, exactly as a user is. \
                         `X-Axiam-Tenant` is honoured only for an account living in \
                         the organization scope, as for a user; a service account \
                         never issues under the organization CA. A certificate-bound token \
                         (`cnf.x5t#S256`) must be presented over mTLS with that \
                         certificate.",
                    ))
                    .build(),
            ),
        );
        // T23.4.1 / RFC 7592. Not a JWT and not an AXIAM principal: an opaque
        // 256-bit handle that authorizes management of one dynamically
        // registered client, and nothing else. Its own scheme so that no
        // generator mistakes it for `bearer` and offers a user's token.
        components.add_security_scheme(
            REGISTRATION_ACCESS_TOKEN_SECURITY_SCHEME,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "The RFC 7592 registration access token `POST /oauth2/register` \
                         returned (and each `PUT` rotates). Opaque, shown once, \
                         **sensitive**: it authorizes reading, replacing and deleting \
                         that one client's registration and nothing else. Accepted only \
                         in the `Authorization` header; a user or service-account access \
                         token is refused.",
                    ))
                    .build(),
            ),
        );
    }
}

/// The name of the security scheme the RFC 7592 client configuration
/// operations list (T23.4.1).
pub const REGISTRATION_ACCESS_TOKEN_SECURITY_SCHEME: &str = "registration_access_token";

/// The name of the security scheme an operation lists when it admits a
/// service-account token.
pub const SERVICE_ACCOUNT_SECURITY_SCHEME: &str = "service_account";

#[cfg(test)]
mod spec_digest_tests {
    use super::{SPEC_DIGEST_KEY, api_doc};

    /// The digest is present, and says which algorithm produced it.
    #[test]
    fn the_document_carries_a_digest() {
        let doc = api_doc();
        let extensions = doc
            .info
            .extensions
            .as_ref()
            .expect("info carries no extensions");
        let value = extensions
            .get(SPEC_DIGEST_KEY)
            .and_then(|v| v.as_str())
            .expect("info carries no spec digest");

        // `sha256:` + 64 hex characters. Naming the algorithm inline is what lets this
        // change one day without every consumer having to guess from the length.
        assert!(
            value.starts_with("sha256:"),
            "unexpected digest form: {value}"
        );
        assert_eq!(value.len(), "sha256:".len() + 64);
        assert!(
            value["sha256:".len()..]
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
    }

    /// Two exports of the same build agree.
    ///
    /// Not a tautology: the digest is computed over a serialization of the whole document,
    /// and if any part of that serialization were order-unstable — a `HashMap` somewhere in
    /// the tree — this would flake. It is the same property the SDK OpenAPI drift gate
    /// depends on, asserted here where the failure names its cause.
    #[test]
    fn the_digest_is_stable_across_exports() {
        let first = api_doc();
        let second = api_doc();
        assert_eq!(
            first.info.extensions.as_ref().unwrap().get(SPEC_DIGEST_KEY),
            second
                .info
                .extensions
                .as_ref()
                .unwrap()
                .get(SPEC_DIGEST_KEY),
        );
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap(),
        );
    }

    /// A document that differs by one path gets a different digest.
    ///
    /// This is the whole point of the field, and the reason `info.version` could not serve:
    /// the version is the release version and moves when a release is cut, so two builds
    /// describing genuinely different APIs can and do report the same string. `main` and a
    /// release branch both said `1.0.0-alpha44` while differing by two paths.
    #[test]
    fn removing_a_path_changes_the_digest() {
        let full = api_doc();
        let before = full
            .info
            .extensions
            .as_ref()
            .unwrap()
            .get(SPEC_DIGEST_KEY)
            .cloned()
            .unwrap();

        let mut trimmed = api_doc();
        let victim = trimmed
            .paths
            .paths
            .keys()
            .next()
            .expect("the spec has no paths")
            .clone();
        // `remove`, not `shift_remove`: `preserve_path_order` is off in this build, so
        // `PathsMap` is a `BTreeMap`. That is also why the digest is stable — a BTreeMap
        // serializes in key order rather than in insertion order.
        trimmed.paths.paths.remove(&victim);
        let after = super::stamp_spec_digest(trimmed)
            .info
            .extensions
            .as_ref()
            .unwrap()
            .get(SPEC_DIGEST_KEY)
            .cloned()
            .unwrap();

        assert_ne!(
            before, after,
            "dropping {victim} left the digest unchanged, so it does not distinguish content"
        );
    }

    /// Re-stamping an already-stamped document is a no-op.
    ///
    /// The digest is computed with the field cleared, so it is a function of the content
    /// rather than of itself. Were it not, stamping twice would produce a different value
    /// the second time and the field would be unusable for comparison.
    #[test]
    fn stamping_is_idempotent() {
        let once = api_doc();
        let expected = once
            .info
            .extensions
            .as_ref()
            .unwrap()
            .get(SPEC_DIGEST_KEY)
            .cloned()
            .unwrap();

        let twice = super::stamp_spec_digest(once);
        assert_eq!(
            twice.info.extensions.as_ref().unwrap().get(SPEC_DIGEST_KEY),
            Some(&expected)
        );
    }
}

#[cfg(test)]
mod discovery_alias_tests {
    use super::api_doc;

    /// I9 — the RFC 8414 alias route (T21.1) is documented alongside the OIDC
    /// discovery path it mirrors, not merely routed.
    #[test]
    fn rfc8414_alias_is_documented() {
        let doc = api_doc();
        assert!(
            doc.paths
                .paths
                .contains_key("/.well-known/oauth-authorization-server"),
            "the RFC 8414 alias must be a documented OpenAPI path"
        );
    }

    /// The alias's documented operation is exactly the OIDC discovery one —
    /// cloned, not independently authored, so the two can never drift (I1).
    ///
    /// Compared via their JSON serialization rather than `assert_eq!` on the
    /// `PathItem`s directly: `utoipa::openapi::PathItem` implements
    /// `PartialEq` but not `Debug` in this build (`Debug` is behind utoipa's
    /// own `debug` feature, which this workspace does not enable), so a
    /// direct `assert_eq!` fails to compile.
    #[test]
    fn rfc8414_alias_matches_oidc_discovery_operation() {
        let doc = api_doc();
        let oidc = doc
            .paths
            .paths
            .get("/.well-known/openid-configuration")
            .expect("OIDC discovery must be documented");
        let alias = doc
            .paths
            .paths
            .get("/.well-known/oauth-authorization-server")
            .expect("the RFC 8414 alias must be documented");
        assert_eq!(
            serde_json::to_value(oidc).unwrap(),
            serde_json::to_value(alias).unwrap()
        );
    }
}

#[cfg(test)]
mod saml_schema_tests {
    use super::api_doc;

    /// F4 W4 P23W4-05: `AcsEndpoint.index` is a `u16` in the model and in
    /// contract §29.2, so the published schema bounds it to `0..=65535`. Without
    /// the maximum a generated SDK types it as an unbounded 32-bit integer and
    /// learns of the bound from a `400`.
    #[test]
    fn the_acs_endpoint_index_is_bounded_to_sixteen_bits() {
        let doc = serde_json::to_value(api_doc()).unwrap();
        let index = &doc["components"]["schemas"]["AcsEndpoint"]["properties"]["index"];
        assert_eq!(index["minimum"], 0, "{index}");
        assert_eq!(index["maximum"], 65_535, "{index}");
    }
}

/// R111-06 (#756): four refusals the handlers return must be declared in the
/// spec. There is no variant checker (D-8); this list is the checker, so a
/// handler that starts returning one of these must be added here, and one that
/// is added here without declaring it fails.
#[cfg(test)]
mod declared_refusal_tests {
    use super::api_doc;

    const TENANT_ROUTES: &[(&str, &str)] = &[
        ("post", "/api/v1/organizations/{org_id}/tenants"),
        ("put", "/api/v1/organizations/{org_id}/tenants/{tenant_id}"),
    ];

    /// `409 already_exists`: the unique issuer + serial indexes.
    const ALREADY_EXISTS: &[(&str, &str)] = &[
        ("post", "/api/v1/certificates"),
        ("post", "/api/v1/certificates/sign-csr"),
        ("post", "/api/v1/organizations/{org_id}/ca-certificates"),
        (
            "post",
            "/api/v1/organizations/{org_id}/ca-certificates/import",
        ),
        (
            "post",
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
        ),
        (
            "post",
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
        ),
    ];

    /// `503 service_unavailable`: a crypto permit (`axiam-pki::permit`) or the
    /// password-hash gate (`axiam_auth::crypto_gate::acquire_hash_permit`:
    /// login, password change and reset confirmation, #772). CA import takes
    /// no permit, so it is not here.
    const UNAVAILABLE: &[(&str, &str)] = &[
        ("post", "/api/v1/auth/login"),
        ("post", "/api/v1/auth/password/change"),
        ("post", "/api/v1/auth/reset/confirm"),
        ("post", "/api/v1/certificates"),
        ("post", "/api/v1/certificates/sign-csr"),
        ("post", "/api/v1/organizations/{org_id}/ca-certificates"),
        (
            "post",
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas",
        ),
        (
            "post",
            "/api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas/sign-csr",
        ),
        ("post", "/api/v1/pgp-keys"),
        ("post", "/api/v1/pgp-keys/sign-audit-batch"),
    ];

    /// `409 conflict` / `stale_version`: `NetworkConflict::StaleRole`.
    const STALE: &[(&str, &str)] = &[
        ("put", "/api/v1/roles/{role_id}"),
        ("delete", "/api/v1/roles/{role_id}"),
        ("post", "/api/v1/roles/{role_id}/users"),
        ("delete", "/api/v1/roles/{role_id}/users/{user_id}"),
        ("post", "/api/v1/roles/{role_id}/service-accounts"),
        (
            "delete",
            "/api/v1/roles/{role_id}/service-accounts/{service_account_id}",
        ),
        ("post", "/api/v1/roles/{role_id}/groups"),
        ("delete", "/api/v1/roles/{role_id}/groups/{group_id}"),
        ("post", "/api/v1/roles/{role_id}/permissions"),
        (
            "delete",
            "/api/v1/roles/{role_id}/permissions/{permission_id}",
        ),
    ];

    fn assert_declares(status: &str, routes: &[(&str, &str)]) {
        let doc = serde_json::to_value(api_doc()).expect("the spec serialises");
        let missing: Vec<String> = routes
            .iter()
            .filter(|(method, path)| {
                doc.pointer(&format!(
                    "/paths/{}/{method}/responses/{status}",
                    path.replace('~', "~0").replace('/', "~1")
                ))
                .is_none()
            })
            .map(|(method, path)| format!("{} {path}", method.to_uppercase()))
            .collect();
        assert!(
            missing.is_empty(),
            "these operations return {status} but do not declare it: {missing:#?}"
        );
    }

    #[test]
    fn tenants_declare_422_reserved_metadata_key() {
        assert_declares("422", TENANT_ROUTES);
    }

    #[test]
    fn certificate_and_ca_writes_declare_409_already_exists() {
        assert_declares("409", ALREADY_EXISTS);
    }

    #[test]
    fn crypto_permit_and_login_gate_declare_503() {
        assert_declares("503", UNAVAILABLE);
    }

    /// R112-10 (#803): the token operation also answers `401`, `429` and `500`.
    #[test]
    fn token_declares_401_429_and_500() {
        for status in ["401", "429", "500"] {
            assert_declares(status, &[("post", "/oauth2/token")]);
        }
    }

    /// `429`: the per-resource-server bucket of `/uma2/perm` and the governor
    /// in front of the three hash-gated routes.
    #[test]
    fn uma_perm_and_hash_gated_routes_declare_429() {
        assert_declares(
            "429",
            &[
                ("post", "/uma2/perm"),
                ("post", "/api/v1/auth/login"),
                ("post", "/api/v1/auth/password/change"),
                ("post", "/api/v1/auth/reset/confirm"),
            ],
        );
    }

    /// Contract 1.77: the answers the four-eyes question, the two limits and
    /// the password-hash gate can give.
    #[test]
    fn contract_1_77_answers_are_declared() {
        let scope = "/api/v1/resources/{resource_id}/scopes/{scope_id}";
        let asked = [
            ("put", "/api/v1/permissions/{permission_id}"),
            ("put", "/api/v1/resources/{resource_id}"),
            ("delete", "/api/v1/resources/{resource_id}"),
            ("put", scope),
            ("delete", scope),
            ("delete", "/api/v1/network/segments/{id}"),
        ];
        assert_declares("403", &asked);
        assert_declares("409", &asked);
        assert_declares(
            "404",
            &[
                ("post", "/api/v1/roles/{role_id}/users"),
                ("post", "/api/v1/roles/{role_id}/groups"),
                ("post", "/api/v1/roles/{role_id}/service-accounts"),
            ],
        );
        assert_declares(
            "400",
            &[
                ("post", "/api/v1/permissions"),
                ("put", "/api/v1/permissions/{permission_id}"),
                ("post", "/api/v1/resources/{resource_id}/scopes"),
                ("put", scope),
                ("post", "/uma2/rreg/resource_set"),
                ("put", "/uma2/rreg/resource_set/{id}"),
            ],
        );
        assert_declares(
            "503",
            &[
                ("post", "/api/v1/users"),
                ("post", "/api/v1/admin/bootstrap"),
                ("post", "/api/v1/account-lock-reports/{report_id}/unlock"),
                ("post", "/api/v1/auth/federation/oidc/callback"),
                ("post", "/api/v1/auth/federation/oauth2/callback"),
            ],
        );
    }

    #[test]
    fn role_and_permission_writes_declare_409_stale_version() {
        assert_declares("409", STALE);
    }
}
