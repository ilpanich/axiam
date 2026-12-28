import { useCallback, useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Pencil, Trash2, KeyRound } from "lucide-react";
import {
  oauth2ClientService,
  validateClientPosture,
  deviceGrantNeedsCredential,
  scopeCeilingMessage,
  DEVICE_CODE_GRANT,
  GRANT_TYPES,
  GRANT_TYPE_HINTS,
  PROVIDER_ID_TOKEN_GRANT,
  OAUTH2_SCOPES,
  OAUTH2_SCOPE_HINTS,
  CLIENT_PROFILES,
  CLIENT_AUTH_METHODS,
  MANAGED_BY_VALUES,
  type OAuth2Client,
  type ClientProfile,
  type ClientAuthMethod,
  type ClientPosturePayload,
  type CreateOAuth2ClientPayload,
  type UpdateOAuth2ClientPayload,
  type ManagedBy,
} from "@/services/oauth2clients";
import {
  registrationTokenService,
  type CreateRegistrationTokenPayload,
  type RegistrationToken,
} from "@/services/registrationTokens";
import { settingsService } from "@/services/settings";
import { ssoLoginService } from "@/services/ssoLogin";
import { federationService } from "@/services/federation";
import { useAuthStore } from "@/stores/auth";
import { getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { PageHeader } from "@/components/PageHeader";
import { DataTable, type Column } from "@/components/DataTable";
import { PaginationControls, SearchBox } from "@/components/ListToolbar";
import { usePaginatedList } from "@/hooks/usePaginatedList";
import { FormDialog } from "@/components/FormDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { SecretRevealModal } from "@/components/SecretRevealModal";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDate, isFutureDate } from "@/lib/utils";
import { usePermissions } from "@/hooks/usePermissions";
import { Textarea } from "@/components/ui/textarea";
import { useModalA11y } from "@/hooks/useModalA11y";

// ─── Helpers ──────────────────────────────────────────────────────────────────

const GRANT_TYPE_LABELS: Record<string, string> = {
  authorization_code: "Auth Code",
  client_credentials: "Client Creds",
  refresh_token: "Refresh Token",
  [PROVIDER_ID_TOKEN_GRANT]: "Provider ID Token",
};

function GrantTypeBadge({ type }: { type: string }) {
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-xs font-medium bg-blue-500/15 text-blue-400 border border-blue-500/30">
      {GRANT_TYPE_LABELS[type] ?? type}
    </span>
  );
}

/**
 * 1.1.0 — a confidential client that holds the device-code grant.
 *
 * Before 1.1.0 the device-code grant authenticated nobody: a device app could
 * hold a client secret and never send it. Now `/oauth2/device_authorization`
 * and the token poll both run the client's credential check, so a confidential
 * client that does not send its credential at both is refused `401
 * invalid_client`. The way out for a device app, which usually cannot keep a
 * secret, is to be a public client.
 *
 * Renders nothing for any other client, so a caller can place it unconditionally.
 */
function DeviceGrantNotice({
  grantTypes,
  method,
}: {
  grantTypes: readonly string[];
  method: ClientAuthMethod | undefined;
}) {
  if (!deviceGrantNeedsCredential(grantTypes, method)) return null;
  return (
    <div
      role="note"
      data-testid="device-grant-notice"
      className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-300 space-y-1"
    >
      <p className="font-medium">Device-code grant on a confidential client</p>
      <p>
        This client holds the device-code grant (<code>{DEVICE_CODE_GRANT}</code>
        ) and authenticates with a credential. Since 1.1.0 it must send that
        credential at both <code>/oauth2/device_authorization</code> and the
        token poll, otherwise the server answers <code>401 invalid_client</code>.
      </p>
      <p>
        Register device apps as public clients (
        <code>token_endpoint_auth_method = none</code>): they cannot keep a
        secret, and a public client is not asked for one.
      </p>
    </div>
  );
}

// ─── X5.1 posture presentation ────────────────────────────────────────────────

const AUTH_METHOD_LABELS: Record<string, string> = {
  client_secret_post: "Client Secret (body)",
  client_secret_basic: "Client Secret (HTTP Basic)",
  tls_client_auth: "mTLS (PKI)",
  self_signed_tls_client_auth: "mTLS (self-signed)",
  private_key_jwt: "Private Key JWT",
  // T21.2 — a public client: no secret is minted, none is shown, and none may
  // ever be presented at the token endpoint.
  none: "Public client (no secret)",
};

const PROFILE_LABELS: Record<string, string> = {
  standard: "Standard",
  fapi2: "FAPI 2.0",
};

/**
 * The posture summary shown in the list. Only the *notable* facts get a badge:
 * a `standard` client authenticating with a secret and no sender constraint —
 * every client that predates X5.1 — renders nothing, so the column draws the
 * eye only to clients that are actually hardened.
 */
function PostureBadges({ client }: { client: OAuth2Client }) {
  const method = client.token_endpoint_auth_method ?? "client_secret_post";
  const badges: { key: string; label: string; className: string; title: string }[] =
    [];

  if (client.profile === "fapi2") {
    badges.push({
      key: "profile",
      label: "FAPI 2.0",
      className:
        "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
      title:
        "Registered under the FAPI 2.0 Security Profile: PAR, strong client authentication and sender-constrained tokens are all enforced.",
    });
  }
  if (method !== "client_secret_post") {
    badges.push({
      key: "auth",
      label: AUTH_METHOD_LABELS[method] ?? method,
      className: "bg-violet-500/15 text-violet-400 border-violet-500/30",
      title: `Authenticates at the token endpoint with ${method}.`,
    });
  }
  if (client.tls_client_certificate_bound_access_tokens) {
    badges.push({
      key: "mtls-bound",
      label: "cert-bound",
      className: "bg-amber-500/15 text-amber-400 border-amber-500/30",
      title:
        "RFC 8705 §3.4 — access tokens are bound to the client's TLS certificate.",
    });
  }
  if (client.dpop_bound_access_tokens) {
    badges.push({
      key: "dpop",
      label: "DPoP",
      className: "bg-amber-500/15 text-amber-400 border-amber-500/30",
      title: "RFC 9449 §5.2 — access tokens are DPoP-bound.",
    });
  }
  if (client.require_par) {
    badges.push({
      key: "par",
      label: "PAR",
      className: "bg-sky-500/15 text-sky-400 border-sky-500/30",
      title:
        "RFC 9126 — this client must push its authorization parameters rather than sending them through the browser.",
    });
  }

  if (badges.length === 0) {
    return <span className="text-xs text-muted-foreground">Standard</span>;
  }

  return (
    <div className="flex flex-wrap gap-1">
      {badges.map((b) => (
        <span
          key={b.key}
          title={b.title}
          className={`inline-flex items-center px-1.5 py-0.5 rounded text-xs font-medium border ${b.className}`}
        >
          {b.label}
        </span>
      ))}
    </div>
  );
}

// ─── T21.4 / D5 — managed_by presentation ──────────────────────────────────

const MANAGED_BY_LABELS: Record<ManagedBy, string> = {
  admin: "Admin",
  dcr: "Self-registered (DCR)",
  cimd: "CIMD",
};

const MANAGED_BY_TITLES: Record<ManagedBy, string> = {
  admin: "Created by an administrator through this page.",
  dcr: "Created by RFC 7591 dynamic client registration — a party this deployment did not vet.",
  cimd: "Materialised from a Client ID Metadata Document — a party this deployment did not vet.",
};

/** `client.managed_by ?? "admin"` — the same fallback the backend's own serde default applies. */
function managedByOf(client: OAuth2Client): ManagedBy {
  return client.managed_by ?? "admin";
}

function ManagedByBadge({ managedBy }: { managedBy: ManagedBy }) {
  if (managedBy === "admin") {
    return (
      <span
        className="text-xs text-muted-foreground"
        title={MANAGED_BY_TITLES.admin}
      >
        {MANAGED_BY_LABELS.admin}
      </span>
    );
  }
  return (
    <span
      title={MANAGED_BY_TITLES[managedBy]}
      className="inline-flex items-center px-1.5 py-0.5 rounded text-xs font-medium bg-fuchsia-500/15 text-fuchsia-400 border border-fuchsia-500/30"
    >
      {MANAGED_BY_LABELS[managedBy]}
    </span>
  );
}

// ─── Checkbox group ───────────────────────────────────────────────────────────

interface CheckboxGroupProps {
  id: string;
  label: string;
  options: readonly string[];
  selected: string[];
  onChange: (v: string[]) => void;
  labelMap?: Record<string, string>;
  /** Per-option explanatory text, rendered under the option. */
  hintMap?: Record<string, string>;
}

function CheckboxGroup({
  id,
  label,
  options,
  selected,
  onChange,
  labelMap,
  hintMap,
}: CheckboxGroupProps) {
  function toggle(opt: string) {
    if (selected.includes(opt)) {
      onChange(selected.filter((v) => v !== opt));
    } else {
      onChange([...selected, opt]);
    }
  }

  return (
    <div className="space-y-2">
      <Label>{label}</Label>
      <div
        className="rounded-md border border-input bg-background/50 p-3 space-y-2"
        role="group"
        aria-label={label}
        id={id}
      >
        {options.map((opt) => (
          <div key={opt}>
            <label className="flex items-center gap-2.5 cursor-pointer hover:text-foreground transition-colors">
              <input
                type="checkbox"
                checked={selected.includes(opt)}
                onChange={() => toggle(opt)}
                className="w-3.5 h-3.5 accent-cyan-400 cursor-pointer"
                aria-label={labelMap?.[opt] ?? opt}
              />
              <span className="text-sm font-mono text-foreground/80">
                {opt}
              </span>
            </label>
            {hintMap?.[opt] && (
              <p className="ml-6 text-xs text-muted-foreground">
                {hintMap[opt]}
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── X5.1 security posture fields ─────────────────────────────────────────────

function Checkbox({
  id,
  checked,
  onChange,
  label,
  hint,
}: {
  id: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  hint?: string;
}) {
  return (
    <div>
      <label
        htmlFor={id}
        className="flex items-center gap-2.5 cursor-pointer hover:text-foreground transition-colors"
      >
        <input
          id={id}
          type="checkbox"
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
          className="w-3.5 h-3.5 accent-cyan-400 cursor-pointer"
        />
        <span className="text-sm text-foreground/80">{label}</span>
      </label>
      {hint && <p className="ml-6 text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

interface PostureFieldsProps {
  posture: ClientPosturePayload;
  onChange: (patch: Partial<ClientPosturePayload>) => void;
  /** Raw textarea value for thumbprints — one per line. */
  thumbprintsRaw: string;
  onThumbprintsRawChange: (v: string) => void;
  idPrefix: string;
}

/**
 * The X5.1 registration surface: profile, client authentication, and the
 * sender-constraining switches.
 *
 * Fields are shown conditionally on the selected authentication method, since
 * the backend's `validate_registration` refuses combinations that mix them —
 * a `tls_client_auth` client with a JWKS registered and no certificate binding
 * is not a client anybody meant to create.
 *
 * `dpop_require_nonce` has no control here: the backend refuses `true`
 * (SEC-097 — nothing reads the stored value), so offering the switch would
 * present a security control that does nothing.
 */
function PostureFields({
  posture,
  onChange,
  thumbprintsRaw,
  onThumbprintsRawChange,
  idPrefix,
}: PostureFieldsProps) {
  const method = posture.token_endpoint_auth_method ?? "client_secret_post";
  const profile = posture.profile ?? "standard";

  return (
    <fieldset className="space-y-4 rounded-md border border-input p-3">
      <legend className="px-1 text-sm font-medium text-foreground/90">
        Security Posture
      </legend>

      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-profile`}>Client Profile</Label>
        <select
          id={`${idPrefix}-profile`}
          value={profile}
          onChange={(e) =>
            onChange({ profile: e.target.value as ClientProfile })
          }
          className="w-full rounded-md border border-input bg-background/50 px-3 py-2 text-sm"
        >
          {CLIENT_PROFILES.map((p) => (
            <option key={p} value={p}>
              {PROFILE_LABELS[p] ?? p}
            </option>
          ))}
        </select>
        <p className="text-xs text-muted-foreground">
          <strong>FAPI 2.0</strong> turns on the whole constraint bundle at
          once: the registration is refused unless it also requires PAR, uses a
          strong authentication method, and sender-constrains its tokens.
        </p>
      </div>

      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-auth-method`}>
          Token Endpoint Authentication
        </Label>
        <select
          id={`${idPrefix}-auth-method`}
          value={method}
          onChange={(e) =>
            onChange({
              token_endpoint_auth_method: e.target.value as ClientAuthMethod,
            })
          }
          className="w-full rounded-md border border-input bg-background/50 px-3 py-2 text-sm"
        >
          {CLIENT_AUTH_METHODS.map((m) => (
            <option key={m} value={m}>
              {AUTH_METHOD_LABELS[m] ?? m}
            </option>
          ))}
        </select>
        {method === "none" && (
          <p className="text-xs text-muted-foreground">
            No secret is generated and none may be presented at the token
            endpoint — for a desktop app, CLI, or single-page app that cannot
            keep one. PKCE is required, and this client cannot hold the{" "}
            <code>client_credentials</code> or token-exchange grants. This
            choice cannot be changed after the client is created; register a
            new client to switch.
          </p>
        )}
      </div>

      {/* RFC 8705 §2.1.2 — exactly one of the three may be set. */}
      {method === "tls_client_auth" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Register <strong>exactly one</strong> expected identity from the
            client's certificate.
          </p>
          <div className="space-y-2">
            <Label htmlFor={`${idPrefix}-tls-subject-dn`}>Subject DN</Label>
            <Input
              id={`${idPrefix}-tls-subject-dn`}
              value={posture.tls_client_auth_subject_dn ?? ""}
              onChange={(e) =>
                onChange({ tls_client_auth_subject_dn: e.target.value })
              }
              placeholder="CN=payments,O=Example,C=GB"
              className="font-mono"
              autoComplete="off"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor={`${idPrefix}-tls-san-dns`}>SAN dNSName</Label>
            <Input
              id={`${idPrefix}-tls-san-dns`}
              value={posture.tls_client_auth_san_dns ?? ""}
              onChange={(e) =>
                onChange({ tls_client_auth_san_dns: e.target.value })
              }
              placeholder="payments.example.com"
              className="font-mono"
              autoComplete="off"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor={`${idPrefix}-tls-san-uri`}>SAN URI</Label>
            <Input
              id={`${idPrefix}-tls-san-uri`}
              value={posture.tls_client_auth_san_uri ?? ""}
              onChange={(e) =>
                onChange({ tls_client_auth_san_uri: e.target.value })
              }
              placeholder="https://payments.example.com"
              className="font-mono"
              autoComplete="off"
            />
          </div>
        </div>
      )}

      {/* Shown for the method that uses them, and whenever any are already
          registered under a method that does not. Thumbprints are validated
          unconditionally (the backend does the same — a malformed value in the
          row is a landmine for the day somebody switches method), so hiding a
          field that can block the save would leave nothing to fix it in. */}
      {(method === "self_signed_tls_client_auth" ||
        thumbprintsRaw.trim() !== "") && (
        <div className="space-y-2">
          <Label htmlFor={`${idPrefix}-thumbprints`}>
            Certificate Thumbprints
          </Label>
          <Textarea
            id={`${idPrefix}-thumbprints`}
            value={thumbprintsRaw}
            onChange={(e) => onThumbprintsRawChange(e.target.value)}
            rows={3}
            className="font-mono"
            aria-label="Certificate thumbprints (one per line)"
          />
          <p className="text-xs text-muted-foreground">
            base64url-unpadded SHA-256 digests of the DER certificate (the same{" "}
            <code>x5t#S256</code> encoding as the <code>cnf</code> claim). One
            per line — more than one permits an overlapping rotation.
            {method !== "self_signed_tls_client_auth" &&
              " Unused by the selected authentication method, but still validated and stored."}
          </p>
        </div>
      )}

      {method === "private_key_jwt" && (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">
            Register <strong>exactly one</strong> key source.
          </p>
          <div className="space-y-2">
            <Label htmlFor={`${idPrefix}-jwks-uri`}>JWKS URI</Label>
            <Input
              id={`${idPrefix}-jwks-uri`}
              value={posture.jwks_uri ?? ""}
              onChange={(e) => onChange({ jwks_uri: e.target.value })}
              placeholder="https://client.example.com/.well-known/jwks.json"
              className="font-mono"
              autoComplete="off"
            />
            <p className="text-xs text-muted-foreground">
              Must be absolute <code>https</code>. Fetched through the
              SSRF-guarded JWKS cache, which refuses private and loopback
              addresses.
            </p>
          </div>
          <div className="space-y-2">
            <Label htmlFor={`${idPrefix}-jwks`}>JWKS (inline)</Label>
            <Textarea
              id={`${idPrefix}-jwks`}
              value={posture.jwks ?? ""}
              onChange={(e) => onChange({ jwks: e.target.value })}
              placeholder='{"keys":[...]}'
              rows={4}
              className="font-mono"
            />
          </div>
        </div>
      )}

      <div className="space-y-2">
        <Label>Sender Constraining</Label>
        <div className="rounded-md border border-input bg-background/50 p-3 space-y-2">
          <Checkbox
            id={`${idPrefix}-mtls-bound`}
            checked={posture.tls_client_certificate_bound_access_tokens ?? false}
            onChange={(v) =>
              onChange({ tls_client_certificate_bound_access_tokens: v })
            }
            label="Certificate-bound access tokens"
            hint="RFC 8705 §3.4 — independent of the authentication method."
          />
          <Checkbox
            id={`${idPrefix}-dpop-bound`}
            checked={posture.dpop_bound_access_tokens ?? false}
            onChange={(v) => onChange({ dpop_bound_access_tokens: v })}
            label="DPoP-bound access tokens"
            hint="RFC 9449 §5.2 — a token carrying both constraints must satisfy both."
          />
          <Checkbox
            id={`${idPrefix}-require-par`}
            checked={posture.require_par ?? false}
            onChange={(v) => onChange({ require_par: v })}
            label="Require pushed authorization requests (PAR)"
            hint="RFC 9126 — authorization parameters are pushed to /oauth2/par rather than sent through the browser."
          />
        </div>
      </div>
    </fieldset>
  );
}

// ─── Shared form fields ───────────────────────────────────────────────────────

/** One entry of the "Default identity provider" select. */
interface IdpOption {
  id: string;
  label: string;
}

/**
 * The options, plus the stored value if the listing no longer offers it.
 *
 * A default naming a provider that has since been disabled must stay visible:
 * a select that silently showed "None" would let the next save look like a
 * clear. The server is the judge of whether it is still valid.
 */
function withCurrentIdp(
  options: readonly IdpOption[],
  current: string,
): readonly IdpOption[] {
  if (!current || options.some((o) => o.id === current)) return options;
  return [...options, { id: current, label: `Unavailable provider (${current})` }];
}

/** `default_idp` rejections are the server's sentence, shown as written. */
function clientSaveError(err: unknown, fallback: string): string {
  if (getApiErrorStatus(err) === 400) return getApiErrorMessage(err, fallback);
  return err instanceof Error ? err.message : fallback;
}

interface ClientFormFieldsProps {
  name: string;
  grantTypes: string[];
  redirectUris: string;
  scopes: string[];
  postLogoutRedirectUris: string;
  backchannelLogoutUri: string;
  posture: ClientPosturePayload;
  thumbprintsRaw: string;
  /** G-B — "" is "None". */
  defaultIdp: string;
  idpOptions: readonly IdpOption[];
  onDefaultIdpChange: (v: string) => void;
  onNameChange: (v: string) => void;
  onGrantTypesChange: (v: string[]) => void;
  onRedirectUrisChange: (v: string) => void;
  onScopesChange: (v: string[]) => void;
  onPostLogoutRedirectUrisChange: (v: string) => void;
  onBackchannelLogoutUriChange: (v: string) => void;
  onPostureChange: (patch: Partial<ClientPosturePayload>) => void;
  onThumbprintsRawChange: (v: string) => void;
  idPrefix: string;
}

function ClientFormFields({
  name,
  grantTypes,
  redirectUris,
  scopes,
  postLogoutRedirectUris,
  backchannelLogoutUri,
  posture,
  thumbprintsRaw,
  defaultIdp,
  idpOptions,
  onDefaultIdpChange,
  onNameChange,
  onGrantTypesChange,
  onRedirectUrisChange,
  onScopesChange,
  onPostLogoutRedirectUrisChange,
  onBackchannelLogoutUriChange,
  onPostureChange,
  onThumbprintsRawChange,
  idPrefix,
}: ClientFormFieldsProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-name`}>Name *</Label>
        <Input
          id={`${idPrefix}-name`}
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="My OAuth2 App"
          required
          autoComplete="off"
        />
      </div>

      <CheckboxGroup
        id={`${idPrefix}-grant-types`}
        label="Grant Types *"
        options={GRANT_TYPES}
        selected={grantTypes}
        onChange={onGrantTypesChange}
        hintMap={GRANT_TYPE_HINTS}
      />
      <DeviceGrantNotice
        grantTypes={grantTypes}
        method={posture.token_endpoint_auth_method}
      />

      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-redirect-uris`}>Redirect URIs</Label>
        <Textarea
          id={`${idPrefix}-redirect-uris`}
          value={redirectUris}
          onChange={(e) => onRedirectUrisChange(e.target.value)}
          placeholder={"https://app.example.com/callback\nhttps://app.example.com/silent-renew"}
          rows={3}
          className="font-mono"
          aria-label="Redirect URIs (one per line)"
        />
        <p className="text-xs text-muted-foreground">One URI per line.</p>
      </div>

      <CheckboxGroup
        id={`${idPrefix}-scopes`}
        label="Scopes"
        options={OAUTH2_SCOPES}
        selected={scopes}
        onChange={onScopesChange}
        hintMap={OAUTH2_SCOPE_HINTS}
      />

      {/* G-B — only admin-managed clients reach these forms; a dcr/cimd client
          opens the read-only detail instead and cannot set a default. */}
      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-default-idp`}>
          Default identity provider
        </Label>
        <select
          id={`${idPrefix}-default-idp`}
          value={defaultIdp}
          onChange={(e) => onDefaultIdpChange(e.target.value)}
          aria-describedby={`${idPrefix}-default-idp-help`}
          className="h-9 w-full rounded-md border border-input bg-background/50 px-3 text-sm"
        >
          <option value="">None</option>
          {withCurrentIdp(idpOptions, defaultIdp).map((o) => (
            <option key={o.id} value={o.id}>
              {o.label}
            </option>
          ))}
        </select>
        <p
          id={`${idPrefix}-default-idp-help`}
          className="text-xs text-muted-foreground"
        >
          When a sign-in starts with no <code>axiam_idp_hint</code>, the login
          page goes straight to this provider. Users can still choose another
          way to sign in. The list is a convenience; the server checks that the
          provider is one this client&apos;s tenant can sign in with.
        </p>
      </div>

      {/* B5 — session/logout settings */}
      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-post-logout-uris`}>
          Post-Logout Redirect URIs
        </Label>
        <Textarea
          id={`${idPrefix}-post-logout-uris`}
          value={postLogoutRedirectUris}
          onChange={(e) => onPostLogoutRedirectUrisChange(e.target.value)}
          placeholder={"https://app.example.com/logged-out"}
          rows={2}
          className="font-mono"
          aria-label="Post-Logout Redirect URIs (one per line)"
        />
        <p className="text-xs text-muted-foreground">
          Allow-list for RP-initiated logout's <code>post_logout_redirect_uri</code>{" "}
          — separate from Redirect URIs, since this one receives a browser
          after logout rather than an authorization code. One URI per line.
        </p>
      </div>

      <div className="space-y-2">
        <Label htmlFor={`${idPrefix}-backchannel-logout-uri`}>
          Back-Channel Logout URI
        </Label>
        <Input
          id={`${idPrefix}-backchannel-logout-uri`}
          value={backchannelLogoutUri}
          onChange={(e) => onBackchannelLogoutUriChange(e.target.value)}
          placeholder="https://app.example.com/backchannel-logout"
          autoComplete="off"
          className="font-mono"
        />
        <p className="text-xs text-muted-foreground">
          Where OIDC back-channel logout tokens are delivered. Leave blank for
          a client that does not participate.
        </p>
      </div>

      <PostureFields
        posture={posture}
        onChange={onPostureChange}
        thumbprintsRaw={thumbprintsRaw}
        onThumbprintsRawChange={onThumbprintsRawChange}
        idPrefix={idPrefix}
      />
    </>
  );
}

// ─── T21.4 / D5 — read-only detail for a non-admin-managed client ─────────

interface DetailRowProps {
  label: string;
  children: React.ReactNode;
}

function DetailRow({ label, children }: DetailRowProps) {
  return (
    <div className="space-y-1">
      <p className="text-xs text-muted-foreground uppercase tracking-wide">
        {label}
      </p>
      <div className="text-sm text-foreground/90 break-all">{children}</div>
    </div>
  );
}

/**
 * Read-only detail for a `dcr`/`cimd` client, shown instead of the edit
 * dialog.
 *
 * There is no server-side refusal to mirror here — `PUT /oauth2-clients/{id}`
 * accepts a patch to a self-registered client exactly as it would for one an
 * administrator created; nothing about `managed_by` changes what that
 * endpoint accepts. This is a UI-only decision, because letting an
 * administrator silently rewrite a party's self-registration is a state
 * AXIAM does not model: nobody at this deployment decided this client's
 * configuration, so nobody here should be able to change it out from under
 * whoever registered it. Deleting it remains available — the server places
 * no restriction on that either, and it is how an operator retires one.
 */
function ReadOnlyClientDialog({
  client,
  onClose,
}: {
  client: OAuth2Client | null;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  useModalA11y(client !== null);

  const handleKeyDown = useCallback(
    (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    },
    [onClose]
  );

  useEffect(() => {
    if (!client) return;
    closeRef.current?.focus();
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [client, handleKeyDown]);

  if (!client) return null;
  const managedBy = managedByOf(client);

  return (
    <div
      ref={dialogRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      aria-modal="true"
      role="dialog"
      aria-labelledby="client-detail-title"
    >
      <div
        className="absolute inset-0 bg-black/60 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 glass-card w-full max-w-md flex flex-col max-h-[90dvh] p-6">
        <div className="flex items-center justify-between pb-4 border-b border-primary/10">
          <h2
            id="client-detail-title"
            className="text-lg font-semibold text-foreground"
          >
            {client.name}
          </h2>
          <button
            ref={closeRef}
            onClick={onClose}
            className="focus-ring text-muted-foreground hover:text-foreground transition-colors rounded p-1"
            aria-label="Close dialog"
          >
            ✕
          </button>
        </div>
        <p className="mt-3 text-sm text-muted-foreground">
          {managedBy === "dcr"
            ? "Registered through dynamic client registration (RFC 7591) by a party this " +
              "deployment did not vet."
            : "Materialised from a Client ID Metadata Document by a party this deployment did " +
              "not vet."}{" "}
          AXIAM does not model an administrator editing a self-registration, so this client is
          read-only here. Delete it if it should no longer exist.
        </p>
        <div className="overflow-y-auto py-4 space-y-3 -mx-6 px-6">
          <DetailRow label="Client ID">{client.client_id}</DetailRow>
          <DetailRow label="Managed By">
            <ManagedByBadge managedBy={managedBy} />
          </DetailRow>
          <DetailRow label="Grant Types">
            {client.grant_types.join(", ") || "—"}
          </DetailRow>
          <DeviceGrantNotice
            grantTypes={client.grant_types}
            method={client.token_endpoint_auth_method}
          />
          <DetailRow label="Redirect URIs">
            {client.redirect_uris.length > 0
              ? client.redirect_uris.join(", ")
              : "—"}
          </DetailRow>
          <DetailRow label="Scopes">
            {client.scopes.length > 0 ? client.scopes.join(", ") : "—"}
          </DetailRow>
          <DetailRow label="Token Endpoint Authentication">
            {client.token_endpoint_auth_method ?? "client_secret_post"}
          </DetailRow>
          <DetailRow label="Last Authorized">
            {client.last_authorized_at
              ? formatDate(client.last_authorized_at)
              : "Never"}
          </DetailRow>
          <DetailRow label="Created">{formatDate(client.created_at)}</DetailRow>
        </div>
        <div className="shrink-0 flex justify-end pt-4 border-t border-primary/10">
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </div>
  );
}

// ─── T21.4 — registration-token issuance ───────────────────────────────────

/**
 * Issuance for the `initial_access_token` mode's single-use credential.
 *
 * **I1** — the caller (`OAuth2ClientsPage`) renders this only when the
 * tenant's `dynamic_registration` is `initial_access_token`: the mint
 * endpoint itself refuses while the tenant is in any other mode (`disabled`
 * or `anonymous`, see `crates/axiam-api-rest/src/handlers/dcr.rs`), so
 * offering the form unconditionally would let an operator fill out a request
 * that always fails.
 */
function RegistrationTokensPanel() {
  const queryClient = useQueryClient();
  const { data: tokens, isLoading } = useQuery({
    queryKey: ["dcr-registration-tokens"],
    queryFn: registrationTokenService.list,
  });

  const [issueOpen, setIssueOpen] = useState(false);
  const [name, setName] = useState("");
  const [expiresInHours, setExpiresInHours] = useState(24);
  const [error, setError] = useState("");

  const [revealOpen, setRevealOpen] = useState(false);
  const [revealedToken, setRevealedToken] = useState("");

  const { can } = usePermissions();
  const canRevoke = can("oauth2_clients:delete");
  const [revokeTarget, setRevokeTarget] = useState<RegistrationToken | null>(null);
  const [revokeError, setRevokeError] = useState("");
  const [revokeNotice, setRevokeNotice] = useState("");

  function refreshTokens() {
    void queryClient.invalidateQueries({ queryKey: ["dcr-registration-tokens"] });
  }

  const revokeMutation = useMutation({
    mutationFn: (token: RegistrationToken) =>
      registrationTokenService.revoke(token.id),
    onSuccess: (_data, token) => {
      refreshTokens();
      setRevokeTarget(null);
      setRevokeNotice(`Registration token "${token.name}" revoked.`);
    },
    onError: (err: unknown, token) => {
      const status = getApiErrorStatus(err);
      if (status === 404) {
        refreshTokens();
        setRevokeTarget(null);
        setRevokeNotice(`Registration token "${token.name}" no longer exists.`);
        return;
      }
      if (status === 409) {
        // The row is stale: it has been used in the meantime.
        refreshTokens();
        setRevokeError(
          "This token has already been used. If a client was registered with it, delete that client instead."
        );
        return;
      }
      setRevokeError(getApiErrorMessage(err, "Failed to revoke registration token."));
    },
  });

  function tokenState(t: RegistrationToken): string {
    if (t.used_at) return `Used ${formatDate(t.used_at)}`;
    // Ahead of expiry: revoking also moves `expires_at` to now.
    if (t.revoked_at) return `Revoked ${formatDate(t.revoked_at)}`;
    return `Expires ${formatDate(t.expires_at)}`;
  }

  const issueMutation = useMutation({
    mutationFn: (payload: CreateRegistrationTokenPayload) =>
      registrationTokenService.create(payload),
    onSuccess: (resp) => {
      void queryClient.invalidateQueries({
        queryKey: ["dcr-registration-tokens"],
      });
      setIssueOpen(false);
      setName("");
      setExpiresInHours(24);
      // Reuses the same one-time-reveal pattern as a client secret: the
      // handle exists in plaintext exactly once.
      setRevealedToken(resp.initial_access_token);
      setRevealOpen(true);
    },
    onError: (err: unknown) => {
      setError(
        err instanceof Error ? err.message : "Failed to issue registration token."
      );
    },
  });

  function handleIssueSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError("");
    if (!name.trim()) {
      setError("Name is required.");
      return;
    }
    issueMutation.mutate({ name: name.trim(), expires_in_hours: expiresInHours });
  }

  return (
    <Card className="mb-6">
      <CardHeader>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <KeyRound size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              Dynamic Registration Tokens
            </CardTitle>
          </div>
          <Button
            size="sm"
            onClick={() => {
              setError("");
              setIssueOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            Issue Registration Token
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        <p className="text-sm text-muted-foreground mb-4">
          Single-use credentials for the <code>initial_access_token</code> self-registration
          mode (RFC 7591 §1.2's protected profile). Each token authorises exactly one
          registration and is shown once, like a client secret.
        </p>
        <p role="status" className="text-sm text-muted-foreground mb-2 empty:mb-0">
          {revokeNotice}
        </p>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : !tokens || tokens.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No registration tokens issued yet.
          </p>
        ) : (
          <ul className="space-y-2">
            {tokens.map((t) => (
              <li
                key={t.id}
                className="flex items-center justify-between gap-3 text-sm rounded-md border border-white/10 px-3 py-2"
              >
                <span className="font-medium">{t.name}</span>
                <span className="ml-auto text-xs text-muted-foreground">
                  {tokenState(t)}
                </span>
                {canRevoke &&
                  !t.used_at &&
                  !t.revoked_at &&
                  isFutureDate(t.expires_at) && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Revoke registration token ${t.name}`}
                      onClick={() => {
                        setRevokeError("");
                        setRevokeNotice("");
                        setRevokeTarget(t);
                      }}
                    >
                      Revoke
                    </Button>
                  )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>

      <FormDialog
        open={issueOpen}
        onClose={() => setIssueOpen(false)}
        title="Issue Registration Token"
        onSubmit={handleIssueSubmit}
        isLoading={issueMutation.isPending}
        submitLabel="Issue"
        error={error}
        errorId="registration-token-create-error"
      >
        <div className="space-y-2">
          <Label htmlFor="reg-token-name">Name *</Label>
          <Input
            id="reg-token-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="mcp-inspector-demo"
            autoComplete="off"
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="reg-token-ttl">Expires in (hours)</Label>
          <Input
            id="reg-token-ttl"
            type="number"
            min={1}
            max={168}
            value={expiresInHours}
            onChange={(e) => setExpiresInHours(Number(e.target.value))}
          />
          <p className="text-xs text-muted-foreground">
            Up to 168 hours (a week). Defaults to 24.
          </p>
        </div>
      </FormDialog>

      <SecretRevealModal
        open={revealOpen}
        onClose={() => {
          setRevealOpen(false);
          setRevealedToken("");
        }}
        title="Registration Token Issued"
        description="Hand this to the registering client as an Authorization: Bearer header. It is single-use and will not be shown again."
        secrets={[{ label: "Initial Access Token", value: revealedToken }]}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => {
          setRevokeError("");
          if (revokeTarget) revokeMutation.mutate(revokeTarget);
        }}
        title="Revoke Registration Token"
        description={`Revoke "${revokeTarget?.name}"? It can no longer be used to register a client. This cannot be undone.`}
        confirmLabel="Revoke"
        error={revokeError}
        isLoading={revokeMutation.isPending}
      />
    </Card>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────────

/**
 * The posture a form starts from. Mirrors the backend's `#[serde(default)]`
 * values so an untouched Security Posture section registers the pre-X5.1
 * client shape rather than a subtly different one.
 */
const DEFAULT_POSTURE: ClientPosturePayload = {
  profile: "standard",
  token_endpoint_auth_method: "client_secret_post",
  tls_client_auth_subject_dn: "",
  tls_client_auth_san_dns: "",
  tls_client_auth_san_uri: "",
  tls_client_certificate_bound_access_tokens: false,
  jwks: "",
  jwks_uri: "",
  dpop_bound_access_tokens: false,
  require_par: false,
};

function useClientFormState() {
  const [name, setName] = useState("");
  const [grantTypes, setGrantTypes] = useState<string[]>(["authorization_code"]);
  const [redirectUris, setRedirectUris] = useState("");
  const [scopes, setScopes] = useState<string[]>(["openid", "profile"]);
  const [postLogoutRedirectUris, setPostLogoutRedirectUris] = useState("");
  const [backchannelLogoutUri, setBackchannelLogoutUri] = useState("");
  // X5.1 — the defaults are exactly the backend's, so a form submitted without
  // touching this section registers the same client it did before X5.1.
  const [posture, setPosture] = useState<ClientPosturePayload>({
    ...DEFAULT_POSTURE,
  });
  const [thumbprintsRaw, setThumbprintsRaw] = useState("");
  // G-B — "" is "None".
  const [defaultIdp, setDefaultIdp] = useState("");
  const [error, setError] = useState("");

  function patchPosture(patch: Partial<ClientPosturePayload>) {
    setPosture((prev) => ({ ...prev, ...patch }));
  }

  function reset() {
    setName("");
    setGrantTypes(["authorization_code"]);
    setRedirectUris("");
    setScopes(["openid", "profile"]);
    setPostLogoutRedirectUris("");
    setBackchannelLogoutUri("");
    setPosture({ ...DEFAULT_POSTURE });
    setThumbprintsRaw("");
    setDefaultIdp("");
    setError("");
  }

  function load(client: OAuth2Client) {
    setName(client.name);
    setGrantTypes(client.grant_types);
    setRedirectUris(client.redirect_uris.join("\n"));
    setScopes(client.scopes);
    // See the OAuth2Client.post_logout_redirect_uris doc: the backend
    // response DTO doesn't echo these back today, so this will populate the
    // field once that gap is fixed and is a harmless no-op (empty string)
    // until then.
    setPostLogoutRedirectUris((client.post_logout_redirect_uris ?? []).join("\n"));
    setBackchannelLogoutUri(client.backchannel_logout_uri ?? "");
    // Each field falls back to the default rather than to `undefined`, so an
    // edit dialog opened on a client the server answered without a posture
    // (the create response DTO omits them) shows the effective values instead
    // of blanks that would silently clear them on save.
    setPosture({
      profile: client.profile ?? DEFAULT_POSTURE.profile,
      token_endpoint_auth_method:
        client.token_endpoint_auth_method ??
        DEFAULT_POSTURE.token_endpoint_auth_method,
      tls_client_auth_subject_dn: client.tls_client_auth_subject_dn ?? "",
      tls_client_auth_san_dns: client.tls_client_auth_san_dns ?? "",
      tls_client_auth_san_uri: client.tls_client_auth_san_uri ?? "",
      tls_client_certificate_bound_access_tokens:
        client.tls_client_certificate_bound_access_tokens ?? false,
      jwks: client.jwks ?? "",
      jwks_uri: client.jwks_uri ?? "",
      dpop_bound_access_tokens: client.dpop_bound_access_tokens ?? false,
      require_par: client.require_par ?? false,
    });
    setThumbprintsRaw(
      (client.self_signed_tls_client_auth_thumbprints ?? []).join("\n")
    );
    setDefaultIdp(client.default_idp ?? "");
    setError("");
  }

  return {
    name,
    setName,
    grantTypes,
    setGrantTypes,
    redirectUris,
    setRedirectUris,
    scopes,
    setScopes,
    postLogoutRedirectUris,
    setPostLogoutRedirectUris,
    backchannelLogoutUri,
    setBackchannelLogoutUri,
    posture,
    patchPosture,
    thumbprintsRaw,
    setThumbprintsRaw,
    defaultIdp,
    setDefaultIdp,
    error,
    setError,
    reset,
    load,
  };
}

/**
 * Fold the raw thumbprint textarea into the posture and hand back a payload
 * fragment ready to send.
 *
 * `parseUris` is reused for the line-splitting because the rule is the same —
 * trim, drop blanks — and having two of them would let them drift.
 */
function posturePayload(
  posture: ClientPosturePayload,
  thumbprintsRaw: string
): ClientPosturePayload {
  return {
    ...posture,
    self_signed_tls_client_auth_thumbprints: parseUris(thumbprintsRaw),
  };
}

function parseUris(raw: string): string[] {
  return raw
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function OAuth2ClientsPage() {
  const queryClient = useQueryClient();

  // T21.4 — gates the registration-token issuance panel (I1: absent unless
  // this tenant's effective policy is `initial_access_token`).
  const { data: settings } = useQuery({
    queryKey: ["system-settings"],
    queryFn: settingsService.getSettings,
  });
  const dynamicRegistrationMode = settings?.oidc?.dynamic_registration ?? "disabled";

  // T21.4 / D5 — `managed_by` filter. The list endpoint
  // (`crates/axiam-api-rest/src/handlers/oauth2_clients.rs::list`) takes only
  // `Pagination` (offset/limit/search) and has no `managed_by` query
  // parameter, so there is no server-side filter to ask for. This filters the
  // page already fetched rather than the whole collection — complete for a
  // tenant under `dcr_max_clients`'s default of 20, approximate above it.
  // Widening the list endpoint's query shape is a Rust-side change and out of
  // this task's scope.
  const [managedByFilter, setManagedByFilter] = useState<"" | ManagedBy>("");

  // Server-paged and server-searched. This page used to fetch the tenant's
  // entire collection in one request and render all of it, which is fine at ten
  // rows and unusable at two hundred with no way to find one by name.
  const {
    items: clients,
    isLoading,
    search,
    setSearch,
    page,
    totalPages,
    total,
    setPage,
    isFiltered,
  } = usePaginatedList<OAuth2Client>(
    ["oauth2-clients"],
    // One hyphenated segment, NOT an "oauth2" sub-path. The `/oauth2/…` prefix
    // belongs to the protocol endpoints (token, authorize, …), which do not sit
    // under `/api/v1` at all — so the sub-path spelling this used to carry
    // matched no route, and every load of the page answered 404. It rendered as
    // a permanently empty client list rather than as an error, which is why it
    // survived a release. `src/test/apiRoutes.test.ts` now checks every path
    // this app requests against `sdks/openapi.json`, so the next such typo
    // fails the suite instead of shipping.
    "/api/v1/oauth2-clients",
  );

  // G-B — the providers a default can name. The public listing is the same
  // resolver the server validates `default_idp` against (inherited
  // organization providers included), so it is the right source whenever the
  // console knows its workspace; otherwise fall back to the tenant's own
  // enabled configs. A failure leaves the select at "None" rather than
  // blocking the form.
  const orgSlug = useAuthStore((s) => s.orgSlug);
  const tenantSlug = useAuthStore((s) => s.tenantSlug);
  const { data: idpOptions = [] } = useQuery<IdpOption[]>({
    queryKey: ["oauth2-client-idp-options", orgSlug, tenantSlug],
    queryFn: async () => {
      if (orgSlug) {
        const list = await ssoLoginService.listProviders(
          orgSlug,
          tenantSlug ?? undefined,
        );
        return list.map((p) => ({
          id: p.id,
          label: p.inherited ? `${p.display_name} (organization)` : p.display_name,
        }));
      }
      const configs = await federationService.getAll();
      return configs
        .filter((c) => c.enabled)
        .map((c) => ({ id: c.id, label: c.provider }));
    },
    staleTime: 60_000,
  });

  // ─── Create state ──────────────────────────────────────────────────────────
  const [createOpen, setCreateOpen] = useState(false);
  const createForm = useClientFormState();

  // ─── Secret reveal ─────────────────────────────────────────────────────────
  const [secretModalOpen, setSecretModalOpen] = useState(false);
  const [revealedClientId, setRevealedClientId] = useState("");
  const [revealedSecret, setRevealedSecret] = useState("");

  const createMutation = useMutation({
    mutationFn: (payload: CreateOAuth2ClientPayload) =>
      oauth2ClientService.create(payload),
    onSuccess: (resp) => {
      void queryClient.invalidateQueries({ queryKey: ["oauth2-clients"] });
      setCreateOpen(false);
      createForm.reset();
      // T21.2 — a public client's creation response carries no client_secret
      // at all (not ""), because there is nothing to show: it never presents
      // one, and the token endpoint refuses one if it did. Checking for
      // `undefined` rather than falsiness is the point — see
      // CreateOAuth2ClientResponse.client_secret.
      if (resp.client_secret !== undefined) {
        setRevealedClientId(resp.client_id);
        setRevealedSecret(resp.client_secret);
        setSecretModalOpen(true);
      }
    },
    onError: (err: unknown) => {
      // A scope above the tenant's ceiling is a 422 whose message names the
      // scopes; show it as the server wrote it. Anything else keeps the
      // message it always had.
      createForm.setError(
        scopeCeilingMessage(err) ??
          clientSaveError(err, "Failed to create OAuth2 client.")
      );
    },
  });

  function handleCreateSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    createForm.setError("");
    if (!createForm.name.trim()) {
      createForm.setError("Name is required.");
      return;
    }
    if (createForm.grantTypes.length === 0) {
      createForm.setError("Select at least one grant type.");
      return;
    }
    const posture = posturePayload(
      createForm.posture,
      createForm.thumbprintsRaw
    );
    // The backend runs the authoritative check and would refuse this with a
    // 400 anyway — running it here names the unmet constraint while the form
    // is still open. See validateClientPosture. No existingMethod: a client
    // being created has no prior registration to cross the public line from.
    const postureError = validateClientPosture(posture, {
      grantTypes: createForm.grantTypes,
    });
    if (postureError) {
      createForm.setError(postureError);
      return;
    }
    const payload: CreateOAuth2ClientPayload = {
      name: createForm.name.trim(),
      redirect_uris: parseUris(createForm.redirectUris),
      grant_types: createForm.grantTypes,
      scopes: createForm.scopes.length > 0 ? createForm.scopes : undefined,
      post_logout_redirect_uris: parseUris(createForm.postLogoutRedirectUris),
      backchannel_logout_uri: createForm.backchannelLogoutUri.trim() || undefined,
      ...(createForm.defaultIdp ? { default_idp: createForm.defaultIdp } : {}),
      ...posture,
    };
    createMutation.mutate(payload);
  }

  // ─── Edit state ────────────────────────────────────────────────────────────
  const [editClient, setEditClient] = useState<OAuth2Client | null>(null);
  const editForm = useClientFormState();

  const editMutation = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string;
      payload: UpdateOAuth2ClientPayload;
    }) => oauth2ClientService.update(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["oauth2-clients"] });
      setEditClient(null);
    },
    onError: (err: unknown) => {
      // See the create handler: a 422 `scope_exceeds_ceiling` names the scopes
      // outside the tenant's `dcr_allowed_scopes`.
      editForm.setError(
        scopeCeilingMessage(err) ??
          clientSaveError(err, "Failed to update OAuth2 client.")
      );
    },
  });

  // T21.4 / D5 — read-only detail for a self-registered client.
  const [detailClient, setDetailClient] = useState<OAuth2Client | null>(null);

  function openEdit(client: OAuth2Client) {
    if (managedByOf(client) !== "admin") {
      setDetailClient(client);
      return;
    }
    setEditClient(client);
    editForm.load(client);
  }

  function handleEditSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    editForm.setError("");
    if (!editClient || !editForm.name.trim()) {
      editForm.setError("Name is required.");
      return;
    }
    if (editForm.grantTypes.length === 0) {
      editForm.setError("Select at least one grant type.");
      return;
    }
    const posture = posturePayload(editForm.posture, editForm.thumbprintsRaw);
    // T21.2 I4 — existingMethod is the client's currently-stored method, not
    // the form's (possibly already-edited) draft, so a patch that tries to
    // cross the public/confidential line is caught the same way the backend
    // catches it: against what is actually registered.
    const postureError = validateClientPosture(posture, {
      grantTypes: editForm.grantTypes,
      existingMethod: editClient.token_endpoint_auth_method ?? "client_secret_post",
    });
    if (postureError) {
      editForm.setError(postureError);
      return;
    }
    editMutation.mutate({
      id: editClient.id,
      payload: {
        name: editForm.name.trim(),
        redirect_uris: parseUris(editForm.redirectUris),
        grant_types: editForm.grantTypes,
        scopes: editForm.scopes,
        post_logout_redirect_uris: parseUris(editForm.postLogoutRedirectUris),
        // "" clears a previously registered URI, matching the backend's
        // Some("") semantics — trimming to empty is deliberate, not a bug.
        backchannel_logout_uri: editForm.backchannelLogoutUri.trim(),
        // G-B — only a *change* is sent (omitted leaves the stored value, so an
        // unrelated edit is never blocked by a default that went stale); `null`
        // is the backend's spelling of "clear".
        ...(editForm.defaultIdp !== (editClient.default_idp ?? "")
          ? { default_idp: editForm.defaultIdp || null }
          : {}),
        // The same Some("") semantics apply to every optional posture string,
        // so sending "" for an emptied field clears it rather than leaving the
        // stored value behind.
        ...posture,
      },
    });
  }

  // ─── Delete state ──────────────────────────────────────────────────────────
  const [deleteClient, setDeleteClient] = useState<OAuth2Client | null>(null);

  const deleteMutation = useMutation({
    mutationFn: (id: string) => oauth2ClientService.remove(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["oauth2-clients"] });
      setDeleteClient(null);
    },
  });

  // ─── Table columns ─────────────────────────────────────────────────────────

  const columns: Column<OAuth2Client>[] = [
    {
      key: "name",
      header: "Name",
      render: (row) => (
        <span className="font-medium text-foreground/90">{row.name}</span>
      ),
    },
    {
      key: "client_id",
      header: "Client ID",
      render: (row) => (
        <span
          className="font-mono text-xs text-foreground/70 max-w-[180px] truncate block"
          title={row.client_id}
        >
          {row.client_id}
        </span>
      ),
    },
    {
      key: "grant_types",
      header: "Grant Types",
      render: (row) => (
        <div className="flex flex-wrap gap-1">
          {row.grant_types.map((gt) => (
            <GrantTypeBadge key={gt} type={gt} />
          ))}
        </div>
      ),
    },
    {
      key: "posture",
      header: "Posture",
      render: (row) => <PostureBadges client={row} />,
    },
    {
      key: "managed_by",
      header: "Managed By",
      render: (row) => <ManagedByBadge managedBy={managedByOf(row)} />,
    },
    {
      key: "redirect_uris",
      header: "Redirect URIs",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {row.redirect_uris.length}{" "}
          {row.redirect_uris.length === 1 ? "URI" : "URIs"}
        </span>
      ),
    },
    {
      key: "created_at",
      header: "Created",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {formatDate(row.created_at)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-24",
      render: (row) => (
        <div className="flex items-center gap-1">
          <button
            aria-label={
              managedByOf(row) === "admin"
                ? `Edit OAuth2 client ${row.name}`
                : `View OAuth2 client ${row.name}`
            }
            onClick={() => openEdit(row)}
            className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
          >
            <Pencil size={14} />
          </button>
          <button
            aria-label={`Delete OAuth2 client ${row.name}`}
            onClick={() => setDeleteClient(row)}
            className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
          >
            <Trash2 size={14} />
          </button>
        </div>
      ),
    },
  ];

  return (
    <div>
      <PageHeader
        title="OAuth2 Clients"
        description="Manage OAuth2 client applications for Authorization Code, Client Credentials, and Refresh Token flows."
        action={
          <Button
            onClick={() => {
              createForm.reset();
              setCreateOpen(true);
            }}
          >
            <Plus size={16} />
            New Client
          </Button>
        }
      />

      {/* T21.4 — only meaningful once initial_access_token mode is on; see
          RegistrationTokensPanel's own I1 doc comment. */}
      {dynamicRegistrationMode === "initial_access_token" && (
        <RegistrationTokensPanel />
      )}

      <div className="flex flex-wrap items-center gap-3 mb-4">
        <SearchBox
          value={search}
          onChange={setSearch}
          noun="clients"
          className="max-w-sm"
          />
        <div className="space-y-1">
          <label
            htmlFor="managed-by-filter"
            className="sr-only"
          >
            Filter by managed by
          </label>
          <select
            id="managed-by-filter"
            aria-label="Filter by managed by"
            value={managedByFilter}
            onChange={(e) => setManagedByFilter(e.target.value as "" | ManagedBy)}
            className="h-9 rounded-md border border-input bg-background/50 px-3 text-sm"
          >
            <option value="">All clients</option>
            {MANAGED_BY_VALUES.map((m) => (
              <option key={m} value={m}>
                {MANAGED_BY_LABELS[m]}
              </option>
            ))}
          </select>
        </div>
      </div>

      <DataTable
        columns={columns}
        data={
          managedByFilter
            ? clients.filter((c) => managedByOf(c) === managedByFilter)
            : clients
        }
        isLoading={isLoading}
        emptyMessage={
          managedByFilter
            ? "No clients on this page match that filter."
            : isFiltered
              ? "No clients match your search."
              : "No OAuth2 clients registered."
        }
        />

      <PaginationControls
        page={page}
        totalPages={totalPages}
        total={total}
        onPageChange={setPage}
        />

      {/* Create dialog */}
      <FormDialog
        open={createOpen}
        onClose={() => {
          setCreateOpen(false);
          createForm.reset();
        }}
        title="New OAuth2 Client"
        onSubmit={handleCreateSubmit}
        isLoading={createMutation.isPending}
        submitLabel="Create"
        error={createForm.error}
        errorId="oauth2-client-create-error"
      >
        <ClientFormFields
          name={createForm.name}
          grantTypes={createForm.grantTypes}
          redirectUris={createForm.redirectUris}
          scopes={createForm.scopes}
          postLogoutRedirectUris={createForm.postLogoutRedirectUris}
          backchannelLogoutUri={createForm.backchannelLogoutUri}
          posture={createForm.posture}
          thumbprintsRaw={createForm.thumbprintsRaw}
          defaultIdp={createForm.defaultIdp}
          idpOptions={idpOptions}
          onDefaultIdpChange={createForm.setDefaultIdp}
          onNameChange={createForm.setName}
          onGrantTypesChange={createForm.setGrantTypes}
          onRedirectUrisChange={createForm.setRedirectUris}
          onScopesChange={createForm.setScopes}
          onPostLogoutRedirectUrisChange={createForm.setPostLogoutRedirectUris}
          onBackchannelLogoutUriChange={createForm.setBackchannelLogoutUri}
          onPostureChange={createForm.patchPosture}
          onThumbprintsRawChange={createForm.setThumbprintsRaw}
          idPrefix="create"
        />
      </FormDialog>

      {/* Edit dialog */}
      <FormDialog
        open={editClient !== null}
        onClose={() => setEditClient(null)}
        title="Edit OAuth2 Client"
        onSubmit={handleEditSubmit}
        isLoading={editMutation.isPending}
        submitLabel="Save Changes"
        error={editForm.error}
        errorId="oauth2-client-edit-error"
      >
        <ClientFormFields
          name={editForm.name}
          grantTypes={editForm.grantTypes}
          redirectUris={editForm.redirectUris}
          scopes={editForm.scopes}
          postLogoutRedirectUris={editForm.postLogoutRedirectUris}
          backchannelLogoutUri={editForm.backchannelLogoutUri}
          posture={editForm.posture}
          thumbprintsRaw={editForm.thumbprintsRaw}
          defaultIdp={editForm.defaultIdp}
          idpOptions={idpOptions}
          onDefaultIdpChange={editForm.setDefaultIdp}
          onNameChange={editForm.setName}
          onGrantTypesChange={editForm.setGrantTypes}
          onRedirectUrisChange={editForm.setRedirectUris}
          onScopesChange={editForm.setScopes}
          onPostLogoutRedirectUrisChange={editForm.setPostLogoutRedirectUris}
          onBackchannelLogoutUriChange={editForm.setBackchannelLogoutUri}
          onPostureChange={editForm.patchPosture}
          onThumbprintsRawChange={editForm.setThumbprintsRaw}
          idPrefix="edit"
        />
      </FormDialog>

      {/* Client secret reveal */}
      <SecretRevealModal
        open={secretModalOpen}
        onClose={() => { setSecretModalOpen(false); setRevealedClientId(""); setRevealedSecret(""); }}
        title="OAuth2 Client Created"
        description="Your confidential OAuth2 client has been created. Save the secret now — it will not be shown again."
        secrets={[
          {
            label: "Client ID",
            value: revealedClientId,
          },
          {
            label: "Client Secret",
            value: revealedSecret,
          },
        ]}
      />

      {/* Delete confirm */}
      <ConfirmDialog
        open={deleteClient !== null}
        onClose={() => setDeleteClient(null)}
        onConfirm={() =>
          deleteClient && deleteMutation.mutate(deleteClient.id)
        }
        title="Delete OAuth2 Client"
        description={`Are you sure you want to delete "${deleteClient?.name}"? This will invalidate all tokens issued to this client.`}
        isLoading={deleteMutation.isPending}
      />

      {/* T21.4 / D5 — read-only detail for a dcr/cimd client */}
      <ReadOnlyClientDialog
        client={detailClient}
        onClose={() => setDetailClient(null)}
      />
    </div>
  );
}
