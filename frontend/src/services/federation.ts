import api from "@/lib/api";
import { fetchAllPages, unwrapList } from "@/services/_pagination";

// ─── Domain Models ────────────────────────────────────────────────────────────

/** Backend protocol discriminator (exact strings from `FederationProtocol::as_str`). */
export type FederationProtocol = "OidcConnect" | "Saml" | "OAuth2";

/**
 * Which identity provider a config is for.
 *
 * Distinct from `provider`, which is a display name an operator types. This is
 * what selects the button's branding, the per-kind defaults below, and the key
 * on which a tenant config overrides an inherited organization one.
 */
export type ProviderKind =
  | "google"
  | "github"
  | "facebook"
  | "apple"
  | "microsoft"
  | "generic_oidc"
  | "generic_oauth2"
  | "generic_saml";

/** Every kind, in the order the admin UI offers them. */
export const PROVIDER_KINDS: ProviderKind[] = [
  "google",
  "microsoft",
  "apple",
  "github",
  "facebook",
  "generic_oidc",
  "generic_oauth2",
  "generic_saml",
];

/**
 * Per-kind form prefills, mirroring `ProviderKind`'s server-side table.
 *
 * These are **prefills only**. Every value is sent explicitly on the wire, so
 * the server never has to guess what an older client meant, and the server's
 * own table stays the authority for behaviour. What this buys is an operator
 * not having to look up Facebook's Graph endpoints to configure Facebook.
 */
export interface ProviderKindDefaults {
  label: string;
  protocol: FederationProtocol;
  /** Both admissible only for Facebook — see the server's `validate_protocol_for_kind`. */
  protocolOptions: FederationProtocol[];
  scopes: string[];
  allowedAlgorithms: string[];
  metadataUrl?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  userinfoEndpoint?: string;
  /** Whether AXIAM ships this provider's own sign-in mark. */
  hasBundledMark: boolean;
  /** Whether the kind takes an operator-chosen slug. */
  usesSlug: boolean;
}

export const PROVIDER_KIND_DEFAULTS: Record<ProviderKind, ProviderKindDefaults> =
  {
    google: {
      label: "Google",
      protocol: "OidcConnect",
      protocolOptions: ["OidcConnect"],
      scopes: ["openid", "email", "profile"],
      allowedAlgorithms: ["RS256"],
      metadataUrl:
        "https://accounts.google.com/.well-known/openid-configuration",
      hasBundledMark: true,
      usesSlug: false,
    },
    microsoft: {
      label: "Microsoft Entra ID",
      protocol: "OidcConnect",
      protocolOptions: ["OidcConnect"],
      scopes: ["openid", "email", "profile"],
      allowedAlgorithms: ["RS256"],
      // A **tenant-specific** authority by default. The `common` authority
      // publishes a templated issuer, which needs an explicit accepted-tenant
      // list — so it is something an operator opts into, not a default.
      metadataUrl:
        "https://login.microsoftonline.com/<your-tenant-id>/v2.0/.well-known/openid-configuration",
      hasBundledMark: true,
      usesSlug: false,
    },
    apple: {
      label: "Apple",
      protocol: "OidcConnect",
      protocolOptions: ["OidcConnect"],
      // Apple rejects `profile`, which is why scopes are per-kind at all.
      scopes: ["name", "email"],
      allowedAlgorithms: ["RS256"],
      metadataUrl: "https://appleid.apple.com/.well-known/openid-configuration",
      hasBundledMark: true,
      usesSlug: false,
    },
    github: {
      label: "GitHub",
      protocol: "OAuth2",
      protocolOptions: ["OAuth2"],
      scopes: ["read:user", "user:email"],
      allowedAlgorithms: [],
      authorizationEndpoint: "https://github.com/login/oauth/authorize",
      tokenEndpoint: "https://github.com/login/oauth/access_token",
      userinfoEndpoint: "https://api.github.com/user",
      hasBundledMark: true,
      usesSlug: false,
    },
    facebook: {
      label: "Facebook",
      protocol: "OAuth2",
      protocolOptions: ["OAuth2", "OidcConnect"],
      scopes: ["email", "public_profile"],
      allowedAlgorithms: [],
      authorizationEndpoint: "https://www.facebook.com/v21.0/dialog/oauth",
      tokenEndpoint: "https://graph.facebook.com/v21.0/oauth/access_token",
      userinfoEndpoint:
        "https://graph.facebook.com/v21.0/me?fields=id,name,email",
      hasBundledMark: true,
      usesSlug: false,
    },
    generic_oidc: {
      label: "Other OpenID Connect provider",
      protocol: "OidcConnect",
      protocolOptions: ["OidcConnect"],
      scopes: ["openid", "email", "profile"],
      allowedAlgorithms: ["RS256"],
      hasBundledMark: false,
      usesSlug: true,
    },
    generic_oauth2: {
      label: "Other OAuth2 provider",
      protocol: "OAuth2",
      protocolOptions: ["OAuth2"],
      scopes: [],
      allowedAlgorithms: [],
      hasBundledMark: false,
      usesSlug: true,
    },
    generic_saml: {
      label: "Other SAML provider",
      protocol: "Saml",
      protocolOptions: ["Saml"],
      scopes: [],
      allowedAlgorithms: [],
      hasBundledMark: false,
      usesSlug: true,
    },
  };

/**
 * Edge length of a custom sign-in-button icon, mirroring
 * `PROVIDER_ICON_SIZE_PX`. The upload control crops and rescales to exactly
 * this, so what reaches the server is always square and always small.
 */
export const PROVIDER_ICON_SIZE_PX = 64;

/** Maximum decoded icon size, mirroring `MAX_PROVIDER_ICON_BYTES`. */
export const MAX_PROVIDER_ICON_BYTES = 16 * 1024;

/**
 * Largest source file the picker will read, before cropping.
 *
 * Not the same limit as the stored icon: the operator uploads a photograph and
 * the browser produces a 64×64 PNG from it. This bound exists so an accidental
 * 200 MB TIFF fails immediately instead of locking the tab while a canvas tries
 * to decode it.
 */
export const MAX_PROVIDER_ICON_SOURCE_BYTES = 5 * 1024 * 1024;

/** How an unlinked external subject is handled (X4). */
export type SubjectMapping = "linked_only" | "jit_provision";

/**
 * X4 — trust for exchanging this provider's tokens (RFC 8693, external issuer).
 *
 * Read the server's own guide before changing any of it:
 * `docs/api/federated-token-exchange.md`. Two fields decide the blast radius:
 * `accepted_audiences` (a token not addressed to us is one we captured, not one
 * we were given) and `scope_map` (deny-by-default — an unmapped partner
 * assertion grants nothing, and there is no passthrough).
 */
export interface TokenExchangeTrust {
  enabled: boolean;
  accepted_audiences: string[];
  subject_mapping: SubjectMapping;
  /** Partner assertion → AXIAM scopes. */
  scope_map: Record<string, string[]>;
  max_token_age_secs: number;
  max_lifetime_secs?: number | null;
  /**
   * H-092: the OAuth2 `client_id`s that may exchange this provider's tokens.
   * Empty means any client that holds the token-exchange grant. An update that
   * omits it leaves the stored list, so clearing it takes an explicit `[]`.
   */
  allowed_client_ids?: string[];
  /** H-092: accept each of this provider's tokens for one exchange only. */
  single_use?: boolean;
}

/** Server default: off, trusting nothing. Mirrors `TokenExchangeTrust::default()`. */
export const DEFAULT_TOKEN_EXCHANGE_TRUST: TokenExchangeTrust = {
  enabled: false,
  accepted_audiences: [],
  subject_mapping: "linked_only",
  scope_map: {},
  max_token_age_secs: 300,
  max_lifetime_secs: null,
  allowed_client_ids: [],
  single_use: false,
};

/** Server-side bounds on `max_token_age_secs` (`axiam_core::models::federation`). */
export const MAX_TOKEN_AGE_CEILING_SECS = 3600;

/**
 * Client-side mirror of `TokenExchangeTrust::validate`.
 *
 * The server is the authority and rejects the same cases; this exists so an
 * operator finds out before they submit, not so the server can skip checking.
 * Returns a human-readable reason, or `null` when the block is acceptable.
 */
export function validateTokenExchangeTrust(
  t: TokenExchangeTrust,
): string | null {
  if (t.enabled && t.accepted_audiences.length === 0) {
    return "At least one accepted audience is required to enable token exchange — there is deliberately no accept-all value.";
  }
  if (t.accepted_audiences.some((a) => a.trim() === "")) {
    return "Accepted audiences must not contain blank entries.";
  }
  if (
    !Number.isInteger(t.max_token_age_secs) ||
    t.max_token_age_secs < 1 ||
    t.max_token_age_secs > MAX_TOKEN_AGE_CEILING_SECS
  ) {
    return `Maximum token age must be a whole number between 1 and ${MAX_TOKEN_AGE_CEILING_SECS} seconds.`;
  }
  if (
    t.max_lifetime_secs !== null &&
    t.max_lifetime_secs !== undefined &&
    t.max_lifetime_secs < 1
  ) {
    return "Maximum issued-token lifetime must be positive.";
  }
  for (const [key, scopes] of Object.entries(t.scope_map)) {
    if (key.trim() === "") {
      return "Scope-map keys must not be blank.";
    }
    if (scopes.length === 0) {
      return `Scope-map entry "${key}" maps to no AXIAM scopes — remove the entry instead.`;
    }
    if (scopes.some((s) => s.trim() === "")) {
      return `Scope-map entry "${key}" maps to a blank scope name.`;
    }
  }
  return null;
}

/**
 * G-A — trust for accepting this provider's ID tokens from native apps
 * (`native_login` on the federation config; the OAuth2 grant
 * `urn:axiam:params:oauth:grant-type:provider-id-token`).
 *
 * Off by default and separate from browser login: configuring a provider for
 * "Sign in with X" in the browser is not agreement to accept ID tokens minted
 * for a mobile app. Mirrors `NativeLoginTrust`
 * (`crates/axiam-core/src/models/federation.rs`); the wire type is
 * `NativeLoginTrustRequest` / `NativeLoginTrustResponse` in axiam-api-rest.
 *
 * Hand-written, and reconciled against `sdks/openapi.json` (W2.5): the
 * response schema requires all three members, which is this interface; the
 * request schema makes `max_token_age_secs` optional (omitted: 300), and this
 * form always sends it.
 */
export interface NativeLoginTrust {
  enabled: boolean;
  /** The parties native apps sign in as (`azp`, else the single `aud`): iOS / Android client ID, Apple bundle ID. */
  client_ids: string[];
  max_token_age_secs: number;
}

/** Server default: off, no client IDs, 300 s. Mirrors `NativeLoginTrust::default()`. */
export const DEFAULT_NATIVE_LOGIN_TRUST: NativeLoginTrust = {
  enabled: false,
  client_ids: [],
  max_token_age_secs: 300,
};

/** `MAX_NATIVE_LOGIN_CLIENT_IDS` on the server. */
export const MAX_NATIVE_LOGIN_CLIENT_IDS = 64;
/** `MAX_NATIVE_LOGIN_CLIENT_ID_LEN` on the server (bytes). */
export const MAX_NATIVE_LOGIN_CLIENT_ID_LEN = 512;

/** Byte length, as the server counts it (`str::len`). */
function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * Check one client ID against the list it would join, in the server's order
 * (blank, length, duplicate). Returns a reason or `null`.
 */
export function validateNativeLoginClientId(
  candidate: string,
  existing: readonly string[],
): string | null {
  if (candidate.trim() === "") {
    return "A client ID must not be blank.";
  }
  const len = utf8Length(candidate);
  if (len > MAX_NATIVE_LOGIN_CLIENT_ID_LEN) {
    return `A client ID of ${len} characters is too long; the maximum is ${MAX_NATIVE_LOGIN_CLIENT_ID_LEN}.`;
  }
  if (existing.includes(candidate)) {
    return `'${candidate}' is already listed.`;
  }
  if (existing.length >= MAX_NATIVE_LOGIN_CLIENT_IDS) {
    return `At most ${MAX_NATIVE_LOGIN_CLIENT_IDS} client IDs may be listed.`;
  }
  return null;
}

/**
 * Client-side mirror of `NativeLoginTrust::validate`.
 *
 * The server is the authority and rejects the same cases (its own error is
 * still shown if it disagrees); this lets an operator find out before they
 * submit. Like the server, every rule except the non-empty one applies whether
 * or not `enabled` is set. Returns a reason, or `null` when acceptable.
 */
export function validateNativeLoginTrust(t: NativeLoginTrust): string | null {
  if (t.enabled && t.client_ids.length === 0) {
    return "Native sign-in needs at least one client ID when enabled. There is no accept-all value, and the web client ID is accepted only when it is listed.";
  }
  if (t.client_ids.length > MAX_NATIVE_LOGIN_CLIENT_IDS) {
    return `Native sign-in lists ${t.client_ids.length} client IDs; the maximum is ${MAX_NATIVE_LOGIN_CLIENT_IDS}.`;
  }
  if (t.client_ids.some((c) => c.trim() === "")) {
    return "Native sign-in client IDs must not contain a blank entry.";
  }
  const tooLong = t.client_ids.find(
    (c) => utf8Length(c) > MAX_NATIVE_LOGIN_CLIENT_ID_LEN,
  );
  if (tooLong !== undefined) {
    return `A native sign-in client ID of ${utf8Length(tooLong)} characters is too long; the maximum is ${MAX_NATIVE_LOGIN_CLIENT_ID_LEN}.`;
  }
  const dup = t.client_ids.find((c, i) => t.client_ids.indexOf(c) !== i);
  if (dup !== undefined) {
    return `Native sign-in lists client ID '${dup}' more than once.`;
  }
  if (
    !Number.isInteger(t.max_token_age_secs) ||
    t.max_token_age_secs < 1 ||
    t.max_token_age_secs > MAX_TOKEN_AGE_CEILING_SECS
  ) {
    return `Native sign-in maximum token age must be a whole number between 1 and ${MAX_TOKEN_AGE_CEILING_SECS} seconds.`;
  }
  return null;
}

/**
 * Server → client representation of a federation config.
 * Note: `client_secret` is write-only and is NEVER returned by the backend.
 */
export interface FederationConfig {
  id: string;
  tenant_id: string;
  provider: string;
  protocol: string;
  metadata_url: string | null;
  client_id: string;
  attribute_map: unknown;
  enabled: boolean;
  /** X4. Always present on responses; absent on pre-X4 servers. */
  token_exchange?: TokenExchangeTrust;
  /** G-A. Absent on a server without native sign-in. */
  native_login?: NativeLoginTrust;
  // --- login-provider fields (absent on a pre-1.30 server) ---
  provider_kind?: ProviderKind;
  provider_slug?: string | null;
  allow_tenant_inheritance?: boolean;
  /**
   * People linked to this provider can neither add nor remove sign-in
   * providers themselves, unless an administrator invites them to link one
   * (LINK-MANAGED). Absent on an older server: off.
   */
  manages_accounts?: boolean;
  /** As stored. Empty means "use the per-kind default". */
  scopes?: string[];
  /** What an empty `scopes` resolves to, computed server-side. */
  effective_scopes?: string[];
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  userinfo_endpoint?: string | null;
  allowed_issuer_tenants?: string[];
  allowed_algorithms?: string[];
  apple_team_id?: string | null;
  apple_key_id?: string | null;
  /** True only for an Apple config with both identifiers set. */
  mints_client_secret?: boolean;
  pkce_required?: boolean;
  button_icon?: string | null;
  has_bundled_mark?: boolean;
  /**
   * Whether the provider returns the browser to the callback URL all providers
   * of before 1.10.0 share, instead of to its own (T-65). Absent on an older
   * server.
   */
  shared_callback_url?: boolean;
  /** Whether it may: only a provider created before 1.10.0. */
  shared_callback_url_available?: boolean;
  /**
   * SAML only: whether IdP responses signed with SHA-1 are accepted (#531).
   * Absent on a pre-1.0.0 server, which accepted them unconditionally.
   */
  allow_sha1_signatures?: boolean;
  /**
   * SAML only: the certificate the IdP's metadata document must be signed
   * with (#530). Absent or null: the metadata is not signature-checked.
   */
  idp_metadata_signing_cert_pem?: string | null;
  /** SAML only: the IdP's entity ID, which a response's Issuer has to equal. */
  idp_entity_id?: string | null;
  /** SAML only: whether another issuer is refused. False for an older provider. */
  enforce_idp_issuer?: boolean;
  /** SAML only: ACS URLs outside AXIAM that the signed-in link may use. */
  extra_acs_urls?: string[];
  created_at: string;
  updated_at: string;
}

/** Client → server payload for creating a federation config. */
export interface CreateFederationConfigRequest {
  provider: string;
  protocol: FederationProtocol;
  metadata_url?: string | null;
  client_id: string;
  client_secret: string;
  attribute_map?: unknown;
  idp_signing_cert_pem?: string | null;
  allowed_algorithms?: string[];
  token_exchange?: TokenExchangeTrust;
  native_login?: NativeLoginTrust;
  provider_kind?: ProviderKind;
  provider_slug?: string | null;
  allow_tenant_inheritance?: boolean;
  manages_accounts?: boolean;
  scopes?: string[];
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  userinfo_endpoint?: string | null;
  allowed_issuer_tenants?: string[];
  apple_team_id?: string | null;
  apple_key_id?: string | null;
  require_pkce?: boolean;
  button_icon?: string | null;
  /** SAML only: accept SHA-1-signed IdP responses (#531). Refused on other protocols. */
  allow_sha1_signatures?: boolean;
  /**
   * SAML only: the IdP metadata signing certificate (#530); on an update, null
   * clears it. Refused on other protocols.
   */
  idp_metadata_signing_cert_pem?: string | null;
  /** SAML only: omitted, it is taken from the metadata. */
  idp_entity_id?: string | null;
  extra_acs_urls?: string[];
}

/** Client → server payload for updating a federation config (all fields optional). */
export interface UpdateFederationConfigRequest {
  /** Migration flag; true is refused for a provider that never used the shared URL. */
  shared_callback_url?: boolean;
  provider?: string;
  metadata_url?: string | null;
  client_id?: string;
  client_secret?: string;
  attribute_map?: unknown;
  enabled?: boolean;
  idp_signing_cert_pem?: string | null;
  allowed_algorithms?: string[];
  /**
   * Replaced **wholesale** by the server when present — never merged field by
   * field. Send the complete block, not a patch: a partial merge of a trust
   * configuration is how an operator ends up keeping an accepted audience they
   * believed they had removed.
   */
  token_exchange?: TokenExchangeTrust;
  /** Replaced wholesale, exactly like `token_exchange`. OIDC providers only may enable it. */
  native_login?: NativeLoginTrust;
  // `provider_kind` is deliberately not updatable: it selects the protocol and
  // the override key, and changing it on a live config would silently re-point
  // which inherited provider a tenant is shadowing.
  provider_slug?: string | null;
  allow_tenant_inheritance?: boolean;
  manages_accounts?: boolean;
  scopes?: string[];
  authorization_endpoint?: string | null;
  token_endpoint?: string | null;
  userinfo_endpoint?: string | null;
  allowed_issuer_tenants?: string[];
  apple_team_id?: string | null;
  apple_key_id?: string | null;
  require_pkce?: boolean;
  button_icon?: string | null;
  /** SAML only: accept SHA-1-signed IdP responses (#531). Refused on other protocols. */
  allow_sha1_signatures?: boolean;
  /**
   * SAML only: the IdP metadata signing certificate (#530); on an update, null
   * clears it. Refused on other protocols.
   */
  idp_metadata_signing_cert_pem?: string | null;
  /** SAML only: on an update, null clears it. */
  idp_entity_id?: string | null;
  /** SAML only: replaced wholesale. */
  extra_acs_urls?: string[];
  /** SAML only: true refuses another issuer; it cannot be turned off again. */
  enforce_idp_issuer?: boolean;
}

// ─── Federation links ─────────────────────────────────────────────────────────

/**
 * A user's established link to an external identity provider.
 *
 * Created by the OIDC/SAML callback when a federated login first resolves to
 * an AXIAM user, and read back so an operator can answer "which IdP accounts
 * can sign in as this user?" — and revoke one.
 */
export interface FederationLink {
  id: string;
  tenant_id: string;
  user_id: string;
  federation_config_id: string;
  /** The `sub` (or SAML NameID) the IdP asserted for this user. */
  external_subject: string;
  external_email: string | null;
  created_at: string;
  updated_at: string;
}

// ─── Service ──────────────────────────────────────────────────────────────────

const BASE = "/api/v1/federation-configs";
const LINKS_BASE = "/api/v1/federation-links";

/**
 * The URLs to register at an identity provider, as the server builds them from
 * the deployment's effective issuer and its configured SPA origins
 * (`GET /api/v1/federation-configs/callback-urls`). The UI never composes one.
 */
export interface FederationCallbackUrls {
  /**
   * The SPA callback route, one per allowed origin: what OIDC and OAuth2
   * providers from before 1.10.0 use while their migration flag is on.
   */
  spa_callback_urls: string[];
  /** Sign in with Apple (`response_mode=form_post`): the server form callback. */
  oidc_form_post_url: string | null;
  /** SAML providers: the assertion consumer service URL. */
  saml_acs_url: string | null;
  /** The same two for the provider asked about alone. Empty without one. */
  provider_spa_callback_urls?: string[];
  provider_oidc_form_post_url?: string | null;
}

/**
 * Which of the server-built URLs a provider of this kind/protocol registers.
 * Apple posts to the server, SAML posts to the ACS, everyone else redirects the
 * browser to the SPA. `shared` is the URL of the migration period instead of
 * the provider's own; SAML has one URL only.
 */
export function callbackUrlsFor(
  urls: FederationCallbackUrls,
  kind: ProviderKind,
  protocol: FederationProtocol,
  shared = false,
): string[] {
  if (protocol === "Saml") return urls.saml_acs_url ? [urls.saml_acs_url] : [];
  if (kind === "apple") {
    const url = shared ? urls.oidc_form_post_url : urls.provider_oidc_form_post_url;
    return url ? [url] : [];
  }
  return (shared ? urls.spa_callback_urls : urls.provider_spa_callback_urls) ?? [];
}

export const federationService = {
  /** With `configId`, also the URLs of that provider alone. */
  getCallbackUrls: (configId?: string): Promise<FederationCallbackUrls> =>
    api
      .get<FederationCallbackUrls>(`${BASE}/callback-urls`, {
        params: configId ? { config_id: configId } : undefined,
      })
      .then((r) => r.data),

  getAll: (): Promise<FederationConfig[]> =>
    fetchAllPages<FederationConfig>(BASE),

  create: (data: CreateFederationConfigRequest): Promise<FederationConfig> =>
    api.post<FederationConfig>(BASE, data).then((r) => r.data),

  getById: (id: string): Promise<FederationConfig> =>
    api.get<FederationConfig>(`${BASE}/${id}`).then((r) => r.data),

  update: (
    id: string,
    data: UpdateFederationConfigRequest,
  ): Promise<FederationConfig> =>
    api.put<FederationConfig>(`${BASE}/${id}`, data).then((r) => r.data),

  remove: (id: string): Promise<void> =>
    api.delete(`${BASE}/${id}`).then(() => undefined),
};

export const federationLinkService = {
  /** Gated on `federation:list` server-side. */
  listForUser: (userId: string): Promise<FederationLink[]> =>
    api
      .get<FederationLink[] | { items: FederationLink[] }>(
        `${LINKS_BASE}/user/${userId}`
      )
      .then((r) => unwrapList(r.data)),

  /** Gated on `federation:delete` server-side. */
  unlink: (id: string): Promise<void> =>
    api.delete(`${LINKS_BASE}/${id}`).then(() => undefined),
};
