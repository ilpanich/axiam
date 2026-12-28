import api from "@/lib/api";
import { fetchAllPages } from "@/services/_pagination";
import type { KeyAlgorithm } from "@/services/certificates";
import {
  readOpaquePolicy,
  type OpaqueKsf,
  type OpaqueMode,
  type OpaquePolicy,
  type OpaqueSuite,
} from "@/services/opaquePolicy";
import {
  readOidcPolicy,
  readServerCertAllowedNames,
  type CimdPolicy,
  type DynamicRegistrationMode,
  type OidcPolicy,
} from "@/services/settings";

// ─── Domain Models ────────────────────────────────────────────────────────────

export interface Organization {
  id: string;
  name: string;
  slug: string;
  metadata?: Record<string, unknown>;
  created_at: string;
  updated_at?: string;
}

/** Backend `TenantStatus` enum, serialized PascalCase. */
export type TenantStatus = "Active" | "Suspended";

/**
 * What a tenant *is*, as distinct from what state it is in.
 *
 * `"organization"` is the organization's own reserved scope — one per
 * organization — where organization-level principals live. It is not a tenant
 * an operator picks from a list of tenants, so the selector offers it
 * separately and by name.
 */
export type TenantKind = "standard" | "organization";

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  /** Lifecycle status; new tenants default to "Active". */
  status: TenantStatus;
  /**
   * Ordinary tenant or the organization's own scope.
   *
   * Optional on the wire: a server older than the organization-scope migration
   * omits it, and every tenant such a server has is standard.
   */
  kind?: TenantKind;
  metadata?: Record<string, unknown>;
  organization_id: string;
  created_at: string;
  updated_at?: string;
}

/**
 * Who holds a CA's signing key.
 *
 * Recorded per CA rather than read from configuration, so a deployment that
 * adopts Vault does not strand the CAs it already has.
 *
 * - `database` — AES-256-GCM ciphertext in the CA row, under the server's
 *   `pki_encryption_key`.
 * - `vault` — a HashiCorp Vault KV v2 secret; the row holds only a path.
 * - `external` — AXIAM holds no key. An imported trust anchor: certificates it
 *   signed are trusted, and AXIAM cannot issue new ones against it.
 */
export type CaKeyCustody = "database" | "vault" | "vault_pki" | "external";

export interface CaCertificate {
  id: string;
  organization_id: string;
  subject: string;
  fingerprint: string;
  public_cert_pem: string;
  key_algorithm: KeyAlgorithm;
  status: "Active" | "Revoked" | "Expired";
  not_before: string;
  not_after: string;
  /** Optional so a server older than the field does not fail the type. */
  key_custody?: CaKeyCustody;
  /**
   * Whether this CA is offered as a trust anchor for mutual TLS.
   *
   * When set, the server exports this CA's **public** certificate to the
   * client-CA bundle at startup and enables client-certificate verification, so
   * an IoT device or service account holding a certificate this CA issued is
   * authenticated by the TLS layer itself. The signing key is not copied and
   * stays with its custodian.
   *
   * Takes effect on the running listeners. Where the operator configured a
   * client-CA bundle of their own, that bundle decides instead; the response's
   * `message` says so.
   */
  mtls_trust_anchor?: boolean;
  /**
   * The issuers above `public_cert_pem`, concatenated PEM, root last.
   *
   * Present for a `vault_pki` CA, where the certificate that signs is an
   * intermediate and its root exists only inside Vault. Absent for a CA that is
   * its own root.
   */
  chain_pem?: string;
  /**
   * Set when this CA signs for one tenant rather than the whole organization.
   *
   * A tenant signing CA is an intermediate created beneath an organization CA
   * and constrained to signing leaves. Absent on every organization-level CA,
   * and on every CA created before tenant signing CAs existed.
   */
  tenant_id?: string;
  /** The CA in this organization that signed this one, when there is one. */
  parent_ca_id?: string;
}

// ─── Security settings ─────────────────────────────────────────────────────────
// GET /organizations/{id}/settings returns the nested `SecuritySettings`.
// PUT /organizations/{id}/settings requires the flat `SetOrgSettings` where
// EVERY field is required and all durations are in SECONDS.
// Source of truth: crates/axiam-core/src/models/settings.rs.

export interface PasswordPolicy {
  min_length: number;
  require_uppercase: boolean;
  require_lowercase: boolean;
  require_digits: boolean;
  require_symbols: boolean;
  password_history_count: number;
  hibp_check_enabled: boolean;
}

export interface MfaPolicy {
  mfa_enforced: boolean;
  mfa_challenge_lifetime_secs: number;
}

export interface LockoutPolicy {
  max_failed_login_attempts: number;
  lockout_duration_secs: number;
  lockout_backoff_multiplier: number;
  max_lockout_duration_secs: number;
}

export interface TokenPolicy {
  access_token_lifetime_secs: number;
  refresh_token_lifetime_secs: number;
}

export interface EmailVerificationPolicy {
  email_verification_required: boolean;
  email_verification_grace_period_hours: number;
}

export interface CertificatePolicy {
  default_cert_validity_days: number;
  max_cert_validity_days: number;
  /**
   * S-7 — the organization baseline for `Server` certificate names. Optional
   * so a server older than the field still types. See `services/settings.ts`.
   */
  server_cert_allowed_names?: string[];
}

export interface NotificationPolicy {
  admin_notifications_enabled: boolean;
}

export interface PrivacyPolicy {
  /**
   * How long a requested account erasure stays cancellable, in days.
   *
   * The window the "Cancel pending deletion" control in Privacy & Data acts
   * within. It was fixed at 30 days server-side, so the control referred to a
   * duration nobody could see or change.
   */
  deletion_grace_period_days: number;
}

/**
 * How hard an authenticator must prove *who* is present during a WebAuthn
 * ceremony. See `services/settings.ts` for the full explanation.
 */
export type WebauthnUserVerification = "discouraged" | "preferred" | "required";

export interface WebauthnPolicy {
  webauthn_user_verification: WebauthnUserVerification;
}

/** What the server applies when the field is absent. */
export const DEFAULT_WEBAUTHN_USER_VERIFICATION: WebauthnUserVerification =
  "preferred";

/** The longest erasure grace window the server accepts (GDPR Art. 12(3)). */
export const MAX_DELETION_GRACE_PERIOD_DAYS = 90;

/** The default the server applies, and what every deployment had before it was settable. */
export const DEFAULT_DELETION_GRACE_PERIOD_DAYS = 30;

/** Nested, fully-resolved org security settings (READ shape). */
export interface SecuritySettings {
  id: string;
  scope: "Org" | "Tenant";
  scope_id: string;
  password: PasswordPolicy;
  mfa: MfaPolicy;
  lockout: LockoutPolicy;
  token: TokenPolicy;
  email: EmailVerificationPolicy;
  certificate: CertificatePolicy;
  notification: NotificationPolicy;
  /** OPAQUE (RFC 9807) policy — the baseline every tenant inherits. */
  opaque: OpaquePolicy;
  /** Retention rules that apply after a subject asks to be erased. */
  privacy?: PrivacyPolicy;
  /** Absent on a server older than the field; callers fall back to `preferred`. */
  webauthn?: WebauthnPolicy;
  /**
   * T21.4/T21.5 — dynamic client registration and client ID metadata
   * documents. Absent on a server older than the block; callers go through
   * `readOidcPolicy`, which applies the same defaults that server would.
   */
  oidc?: OidcPolicy;
  created_at: string;
  updated_at: string;
}

/** Flat org settings input (WRITE shape) — ALL fields required, SECONDS. */
export interface SetOrgSettings {
  // Password
  min_length: number;
  require_uppercase: boolean;
  require_lowercase: boolean;
  require_digits: boolean;
  require_symbols: boolean;
  password_history_count: number;
  hibp_check_enabled: boolean;
  // MFA
  mfa_enforced: boolean;
  mfa_challenge_lifetime_secs: number;
  // Lockout
  max_failed_login_attempts: number;
  lockout_duration_secs: number;
  lockout_backoff_multiplier: number;
  max_lockout_duration_secs: number;
  // Token
  access_token_lifetime_secs: number;
  refresh_token_lifetime_secs: number;
  // Email
  email_verification_required: boolean;
  email_verification_grace_period_hours: number;
  // Certificate
  default_cert_validity_days: number;
  max_cert_validity_days: number;
  // S-7. Required for the reason the OPAQUE comment below gives: this PUT
  // replaces the whole row, the backend's default for an absent list is `[]`,
  // and `reconcile_tenant_overrides` then narrows every tenant to the row just
  // written. Omitted, a save of any other setting emptied the organization's
  // Server-name allow-list and every tenant's with it.
  server_cert_allowed_names: string[];
  // Notification
  admin_notifications_enabled: boolean;
  // OPAQUE. Required here like every other field, because this PUT replaces the
  // whole row: the backend defaults these to `disabled` when they are absent,
  // so omitting them from a save turns OPAQUE off org-wide.
  opaque_mode: OpaqueMode;
  opaque_suite: OpaqueSuite;
  opaque_ksf: OpaqueKsf;
  // Privacy. Required here for the same reason: the PUT replaces the whole
  // row, and the server's default for an absent value is 30 days.
  deletion_grace_period_days: number;
  // WebAuthn. Required for the same reason again, and here the consequence is
  // the sharpest: the server's default for an absent value is `preferred`, so
  // omitting it from a save would silently relax an organization that had set
  // `required` — with nothing in the response to say so.
  webauthn_user_verification: WebauthnUserVerification;
  // OIDC. The comment above was written for one field and is true of all nine
  // below: every one is `#[serde(default)]` on the backend's `SetOrgSettings`,
  // this PUT replaces the whole row, and `reconcile_tenant_overrides` then
  // clamps every tenant against the row that was just written. So a save that
  // omitted them turned dynamic registration and client ID metadata documents
  // off org-wide *and* discarded every tenant's stated posture — triggered by
  // editing a password rule, with nothing in the response to say so.
  //
  // `sensitive_scopes_enabled` and `default_locale` have no form control on
  // this page and are carried through unedited. A field with no UI still has
  // to make the round trip.
  sensitive_scopes_enabled: boolean;
  default_locale: string | null;
  // G-2 / D-20 — carried through unedited, for the same reason.
  saml_idp_enabled: boolean;
  // G-5 / D-45 — carried through unedited, for the same reason. Optional so a
  // caller written before the SSF transmitter still type-checks.
  ssf_enabled?: boolean;
  dynamic_registration: DynamicRegistrationMode;
  dcr_allowed_scopes: string[];
  dcr_allowed_redirect_hosts: string[];
  external_client_allowed_resources: string[];
  dcr_max_clients: number;
  dcr_unused_client_ttl_days: number;
  cimd: CimdPolicy;
}

/** Flatten a nested SecuritySettings into the flat SetOrgSettings input. */
export function flattenOrgSettings(s: SecuritySettings): SetOrgSettings {
  return {
    min_length: s.password.min_length,
    require_uppercase: s.password.require_uppercase,
    require_lowercase: s.password.require_lowercase,
    require_digits: s.password.require_digits,
    require_symbols: s.password.require_symbols,
    password_history_count: s.password.password_history_count,
    hibp_check_enabled: s.password.hibp_check_enabled,
    mfa_enforced: s.mfa.mfa_enforced,
    mfa_challenge_lifetime_secs: s.mfa.mfa_challenge_lifetime_secs,
    max_failed_login_attempts: s.lockout.max_failed_login_attempts,
    lockout_duration_secs: s.lockout.lockout_duration_secs,
    lockout_backoff_multiplier: s.lockout.lockout_backoff_multiplier,
    max_lockout_duration_secs: s.lockout.max_lockout_duration_secs,
    access_token_lifetime_secs: s.token.access_token_lifetime_secs,
    refresh_token_lifetime_secs: s.token.refresh_token_lifetime_secs,
    email_verification_required: s.email.email_verification_required,
    email_verification_grace_period_hours:
      s.email.email_verification_grace_period_hours,
    default_cert_validity_days: s.certificate.default_cert_validity_days,
    max_cert_validity_days: s.certificate.max_cert_validity_days,
    // Through the guard: a server older than the field sends none, and `[]`
    // is what that server would apply.
    server_cert_allowed_names: readServerCertAllowedNames(s),
    admin_notifications_enabled: s.notification.admin_notifications_enabled,
    // Read through the guard rather than `s.opaque.*`: a settings row written
    // before the OPAQUE migration carries no such block, and an `undefined`
    // here would be dropped from the JSON body and land back as `disabled`.
    ...readOpaquePolicy(s),
    // Same guard, same reason: a server older than the privacy block sends no
    // `privacy`, and an `undefined` would be dropped from the body and land
    // back as the server's own 30-day default anyway — but going through the
    // constant keeps the form control from rendering an empty number input.
    deletion_grace_period_days:
      s.privacy?.deletion_grace_period_days ?? DEFAULT_DELETION_GRACE_PERIOD_DAYS,
    // Same guard once more. A server older than the WebAuthn block sends no
    // `webauthn`, and the fallback is the value that server would itself apply.
    webauthn_user_verification:
      s.webauthn?.webauthn_user_verification ?? DEFAULT_WEBAUTHN_USER_VERIFICATION,
    // And once more for the OIDC block, where the guard matters most: nine
    // fields, seven of them Phase 21 security controls, all defaulted server-
    // side. `readOidcPolicy` returns every one of them, so what the form sends
    // back is what the GET reported rather than the defaults.
    ...readOidcPolicy(s),
  };
}

// ─── Request payloads ─────────────────────────────────────────────────────────

export interface CreateOrganizationPayload {
  name: string;
  slug: string;
  metadata?: Record<string, unknown>;
}

export type UpdateOrganizationPayload = Partial<CreateOrganizationPayload>;

export interface CreateTenantPayload {
  name: string;
  slug: string;
  metadata?: Record<string, unknown>;
}

export type UpdateTenantPayload = Partial<CreateTenantPayload> & {
  status?: TenantStatus;
};

export interface GenerateCaCertPayload {
  subject: string;
  key_algorithm: KeyAlgorithm;
  validity_days: number;
}

/**
 * Body of the import endpoint (BYOK).
 *
 * No subject, validity or algorithm: all three come from the certificate.
 */
export interface ImportCaCertPayload {
  public_cert_pem: string;
  /** Omit to register the certificate as a trust anchor only. Write-only. */
  private_key_pem?: string;
}

/// Generation response flattens the CA certificate and adds the one-time
/// PEM-encoded private key (never retrievable again).
///
/// `private_key_pem` is optional because under `vault_pki` custody there is no
/// key to return: Vault generated it and exposes no API that exports it. The
/// thing to save in that case is `chain_pem` — Vault hands over a generated
/// root's certificate exactly once.
export interface GeneratedCaCertificate extends CaCertificate {
  private_key_pem?: string;
}

// ─── Organizations service ────────────────────────────────────────────────────

export const orgService = {
  list: (): Promise<Organization[]> =>
    fetchAllPages<Organization>("/api/v1/organizations"),

  get: (orgId: string): Promise<Organization> =>
    api.get<Organization>(`/api/v1/organizations/${orgId}`).then((r) => r.data),

  create: (payload: CreateOrganizationPayload): Promise<Organization> =>
    api
      .post<Organization>("/api/v1/organizations", payload)
      .then((r) => r.data),

  update: (
    orgId: string,
    payload: UpdateOrganizationPayload
  ): Promise<Organization> =>
    api
      .put<Organization>(`/api/v1/organizations/${orgId}`, payload)
      .then((r) => r.data),

  remove: (orgId: string): Promise<void> =>
    api.delete(`/api/v1/organizations/${orgId}`).then(() => undefined),
};

// ─── Tenants service ──────────────────────────────────────────────────────────

export const tenantService = {
  list: (orgId: string): Promise<Tenant[]> =>
    fetchAllPages<Tenant>(`/api/v1/organizations/${orgId}/tenants`),

  get: (orgId: string, tenantId: string): Promise<Tenant> =>
    api
      .get<Tenant>(`/api/v1/organizations/${orgId}/tenants/${tenantId}`)
      .then((r) => r.data),

  create: (orgId: string, payload: CreateTenantPayload): Promise<Tenant> =>
    api
      .post<Tenant>(`/api/v1/organizations/${orgId}/tenants`, payload)
      .then((r) => r.data),

  update: (
    orgId: string,
    tenantId: string,
    payload: UpdateTenantPayload
  ): Promise<Tenant> =>
    api
      .put<Tenant>(
        `/api/v1/organizations/${orgId}/tenants/${tenantId}`,
        payload
      )
      .then((r) => r.data),

  /**
   * Export the tenant's audit trail (T-118).
   *
   * The server streams newline-delimited JSON — one audit entry per line, then
   * a manifest line carrying the record count, a SHA-256 digest over the
   * entries and the id of the receipt the export just wrote. `remove` below
   * refuses with 409 unless such a receipt exists and is under six hours old,
   * so this is not an optional nicety: it is the first half of deleting a
   * tenant.
   *
   * Returns the raw body so the caller can hand it to the operator; nothing is
   * parsed here beyond keeping it a string.
   */
  exportAudit: (orgId: string, tenantId: string): Promise<string> =>
    api
      .post<string>(
        `/api/v1/organizations/${orgId}/tenants/${tenantId}/audit-export`,
        undefined,
        { responseType: "text" }
      )
      .then((r) => r.data),

  remove: (orgId: string, tenantId: string): Promise<void> =>
    api
      .delete(`/api/v1/organizations/${orgId}/tenants/${tenantId}`)
      .then(() => undefined),
};

// ─── CA Certificates service ──────────────────────────────────────────────────

export const caCertService = {
  list: (orgId: string): Promise<CaCertificate[]> =>
    fetchAllPages<CaCertificate>(`/api/v1/organizations/${orgId}/ca-certificates`),

  generate: (
    orgId: string,
    payload: GenerateCaCertPayload
  ): Promise<GeneratedCaCertificate> =>
    api
      .post<GeneratedCaCertificate>(
        `/api/v1/organizations/${orgId}/ca-certificates`,
        payload
      )
      .then((r) => r.data),

  /**
   * Register a CA the organization already has, instead of generating one.
   *
   * For an organization whose root lives offline, in an HSM, or in an existing
   * internal PKI and which wants AXIAM in the chain rather than at the top of
   * it. Subject, validity window and key algorithm are read from the
   * certificate server-side and are not part of the request — a caller that
   * could name them separately could name a subject the certificate does not
   * have.
   *
   * With `private_key_pem`, the server takes custody of the key (Vault when
   * configured, otherwise sealed into the row) and can issue against the CA.
   * Without it, the certificate is a trust anchor only.
   */
  import: (
    orgId: string,
    payload: ImportCaCertPayload
  ): Promise<CaCertificate> =>
    api
      .post<CaCertificate>(
        `/api/v1/organizations/${orgId}/ca-certificates/import`,
        payload
      )
      .then((r) => r.data),

  revoke: (orgId: string, certId: string): Promise<void> =>
    api
      .post(`/api/v1/organizations/${orgId}/ca-certificates/${certId}/revoke`)
      .then(() => undefined),

  /**
   * Offer this CA — or stop offering it — as an mTLS client trust anchor.
   *
   * Read `restart_required` from the response rather than assuming it. This
   * comment used to say it was "always true", which stopped being so once the
   * listener learned to reload its anchor set: `ca_certificates.rs` returns
   * `false` when the live listener was reloaded — the ordinary case on a TLS
   * deployment — and `true` when there was no listener to reload into
   * (plaintext), where the flag is merely stored and applies at the next start,
   * or when the reload of a listener failed. Surface whichever the server actually said,
   * rather than letting the toggle imply it took effect when it did not.
   */
  setMtlsTrustAnchor: (
    orgId: string,
    certId: string,
    enabled: boolean
  ): Promise<MtlsTrustAnchorResponse> =>
    api
      .put<MtlsTrustAnchorResponse>(
        `/api/v1/organizations/${orgId}/ca-certificates/${certId}/mtls-trust-anchor`,
        { enabled }
      )
      .then((r) => r.data),

  /**
   * Move this CA's signing key to the custodian the deployment is configured
   * for — in practice, out of the database and into Vault.
   *
   * Custody is recorded per CA rather than read from configuration, so adopting
   * Vault does not move the CAs that already exist. Without this the only route
   * out of database custody is to generate a new CA and re-issue every leaf
   * beneath it, which for a trust anchor means touching every relying party.
   *
   * Takes effect immediately — no restart. The row is the authority on where a
   * key lives and the signing path reads it per request.
   */
  migrateCustody: (
    orgId: string,
    certId: string
  ): Promise<MigrateCustodyResponse> =>
    api
      .post<MigrateCustodyResponse>(
        `/api/v1/organizations/${orgId}/ca-certificates/${certId}/migrate-custody`
      )
      .then((r) => r.data),
};

/** What a `migrateCustody` call moved. */
export interface MigrateCustodyResponse {
  ca_certificate_id: string;
  previous_custody: CaKeyCustody;
  key_custody: CaKeyCustody;
  key_locator: string | null;
}

/** Acknowledgement of a `setMtlsTrustAnchor` call. */
export interface MtlsTrustAnchorResponse {
  ca_certificate_id: string;
  mtls_trust_anchor: boolean;
  /** See `caCertService.setMtlsTrustAnchor`. */
  restart_required: boolean;
  message: string;
}

// ─── Tenant signing CAs ───────────────────────────────────────────────────────
//
// The intermediate between an organization's trust anchor and one tenant's
// certificates. Issuing every tenant's leaves straight from the anchor means
// one tenant's compromised issuance is the whole estate's problem, and rotating
// the anchor is a co-ordinated change at every relying party. A tenant signing
// CA is revoked and replaced on its own.

export interface GenerateSigningCaPayload {
  /** The organization CA that signs it — must be Active and hold a key. */
  parent_ca_id: string;
  subject: string;
  key_algorithm: KeyAlgorithm;
  /** Capped server-side to the parent CA's own expiry. */
  validity_days: number;
}

export interface SignSigningCaCsrPayload {
  parent_ca_id: string;
  /** PEM-encoded PKCS#10 certificate signing request. */
  csr_pem: string;
  validity_days: number;
}

export const signingCaService = {
  list: (orgId: string, tenantId: string): Promise<CaCertificate[]> =>
    fetchAllPages<CaCertificate>(
      `/api/v1/organizations/${orgId}/tenants/${tenantId}/signing-cas`
    ),

  /**
   * Create one with the key generated by whoever the server's custodian is.
   *
   * `private_key_pem` comes back exactly once and only when there is one:
   * under Vault's PKI engine the key is born inside Vault and no API exports
   * it, so the response omits the field rather than sending an empty one.
   */
  generate: (
    orgId: string,
    tenantId: string,
    payload: GenerateSigningCaPayload
  ): Promise<GeneratedCaCertificate> =>
    api
      .post<GeneratedCaCertificate>(
        `/api/v1/organizations/${orgId}/tenants/${tenantId}/signing-cas`,
        payload
      )
      .then((r) => r.data),

  /**
   * Sign a request the tenant produced elsewhere.
   *
   * Nothing is returned once, because nothing was generated here: the private
   * key is wherever the CSR was made and never reaches AXIAM. The subject comes
   * from the CSR; its requested extensions do not — the server decides that
   * this is a CA and constrains it to signing leaves.
   */
  signCsr: (
    orgId: string,
    tenantId: string,
    payload: SignSigningCaCsrPayload
  ): Promise<CaCertificate> =>
    api
      .post<CaCertificate>(
        `/api/v1/organizations/${orgId}/tenants/${tenantId}/signing-cas/sign-csr`,
        payload
      )
      .then((r) => r.data),

  /**
   * Revoke one. Routed through the organization CA endpoint because a tenant
   * signing CA *is* a CA certificate and is revoked as one.
   */
  revoke: (orgId: string, certId: string): Promise<void> =>
    api
      .post(`/api/v1/organizations/${orgId}/ca-certificates/${certId}/revoke`)
      .then(() => undefined),
};

// ─── Organization settings service ───────────────────────────────────────────

export const orgSettingsService = {
  get: (orgId: string): Promise<SecuritySettings> =>
    api
      .get<SecuritySettings>(`/api/v1/organizations/${orgId}/settings`)
      .then((r) => r.data),

  update: (
    orgId: string,
    payload: SetOrgSettings
  ): Promise<SecuritySettings> =>
    api
      .put<SecuritySettings>(
        `/api/v1/organizations/${orgId}/settings`,
        payload
      )
      .then((r) => r.data),
};
