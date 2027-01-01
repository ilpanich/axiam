import { useState, useMemo } from "react";
import { Link } from "react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Settings,
  Shield,
  Clock,
  Smartphone,
  Bell,
  Fingerprint,
  KeyRound,
  Pencil,
  X,
  Loader2,
  AlertCircle,
  CheckCircle2,
  ChevronRight,
  UserPlus,
  Globe,
  Server as ServerIcon,
  RadioTower,
} from "lucide-react";
import {
  settingsService,
  cleanAllowedNames,
  readOidcPolicy,
  readServerCertAllowedNames,
  surfaceLayer,
  validateCimdPolicy,
  validateDcrPolicy,
  DEFAULT_CIMD_POLICY,
  DEFAULT_DCR_MAX_CLIENTS,
  DEFAULT_DCR_UNUSED_CLIENT_TTL_DAYS,
  type CimdPolicy,
  type SecuritySettings,
  type SurfaceKey,
  type SurfaceLayer,
  type TenantSettingsOverride,
  type WebauthnUserVerification,
  type DynamicRegistrationMode,
} from "@/services/settings";
import {
  opaqueRelaxationWarning,
  readOpaquePolicy,
  type OpaqueKsf,
  type OpaqueMode,
  type OpaqueSuite,
} from "@/services/opaquePolicy";
import {
  OpaquePolicyFields,
  OpaquePolicySummary,
} from "@/components/OpaquePolicyFields";
import { getApiErrorMessage, staleWriteMessage } from "@/lib/apiError";
import { PageHeader } from "@/components/PageHeader";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { BooleanDisplay, NumberDisplay } from "./policyFields";
import { DcrPolicyFields, DcrPolicySummary } from "./dcrPolicy";
import { CimdPolicyFields, CimdPolicySummary } from "./cimdPolicy";
import { ServerNamesFields, ServerNamesSummary } from "./serverNamesPolicy";
import { SurfaceSwitches } from "./surfaceSwitches";
import { SETTING_EFFECT, SURFACE_LABELS } from "./policyText";
import { useAuthStore } from "@/stores/auth";

// ─── Flat editable view-model (minutes where presented as minutes) ────────────
// The backend stores token/lockout/mfa durations in SECONDS. We present the
// long-lived ones in friendlier units (minutes/days) and convert on save.
// Every field here maps 1:1 to a backend SecuritySettings/TenantSettingsOverride
// field — no invented keys.

interface SettingsForm {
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
  mfa_challenge_lifetime_min: number; // backend: mfa_challenge_lifetime_secs
  // Lockout
  max_failed_login_attempts: number;
  lockout_duration_min: number; // backend: lockout_duration_secs
  // Token
  access_token_lifetime_min: number; // backend: access_token_lifetime_secs
  refresh_token_lifetime_days: number; // backend: refresh_token_lifetime_secs
  // Email
  email_verification_required: boolean;
  // Certificate
  default_cert_validity_days: number;
  // S-7 — seeded from the *effective* list and always sent back. The server
  // stores only what differs from the organization baseline, so sending the
  // effective list unedited stores exactly what is stored now; omitting it,
  // as this form did before the card existed, dropped a tenant's narrowing.
  server_cert_allowed_names: string[];
  // Notification
  admin_notifications_enabled: boolean;
  // OPAQUE
  opaque_mode: OpaqueMode;
  opaque_suite: OpaqueSuite;
  opaque_ksf: OpaqueKsf;
  // WebAuthn
  webauthn_user_verification: WebauthnUserVerification;
  // T21.4 — Dynamic client registration (RFC 7591)
  dynamic_registration: DynamicRegistrationMode;
  dcr_allowed_scopes: string[];
  dcr_allowed_redirect_hosts: string[];
  external_client_allowed_resources: string[];
  dcr_max_clients: number;
  dcr_unused_client_ttl_days: number;
  // T21.5 — the CIMD posture, whole. Not flattened into the form the way every
  // other block is, because the backend models it as one object and overrides
  // it as one object; splitting it here and rejoining it on save would be the
  // per-field merge the policy exists to refuse.
  cimd: CimdPolicy;
  // P23W4-07 — disable-only switches, seeded from the *effective* value. The
  // form value is not what gets sent: `PUT /settings` replaces the tenant's
  // override and an omitted field means "inherit", so `toOverride` sends a
  // switch only when the administrator changed it or the tenant's own override
  // already carries it (#600). Sending the effective value unconditionally
  // pinned an inherited `false` into the override of every tenant saved while
  // the organization had the surface off.
  saml_idp_enabled: boolean;
  ssf_enabled: boolean;
}

/**
 * What each value actually does to a security key, in the terms an admin cares
 * about. Named rather than inlined so the edit and read-only views cannot drift.
 *
 * The passwordless caveat is stated on every value because it is the one thing
 * this control does *not* govern: usernameless sign-in always requires user
 * verification, since there the key is the only factor.
 */
const WEBAUTHN_UV_HELP: Record<WebauthnUserVerification, string> = {
  discouraged:
    "Security keys enrol without a PIN prompt. Appropriate only where the key is always a second factor behind a password.",
  preferred:
    "A PIN is requested when the key supports one and accepted either way, so a YubiKey with no PIN configured still enrols. Whether verification happened is recorded on the credential.",
  required:
    "A key that cannot verify its user is refused at enrolment — this excludes every security key with no PIN configured.",
};

const SECS_PER_MIN = 60;
const SECS_PER_DAY = 86_400;

function toForm(s: SecuritySettings): SettingsForm {
  return {
    min_length: s.password.min_length,
    require_uppercase: s.password.require_uppercase,
    require_lowercase: s.password.require_lowercase,
    require_digits: s.password.require_digits,
    require_symbols: s.password.require_symbols,
    password_history_count: s.password.password_history_count,
    hibp_check_enabled: s.password.hibp_check_enabled,
    mfa_enforced: s.mfa.mfa_enforced,
    mfa_challenge_lifetime_min: Math.round(
      s.mfa.mfa_challenge_lifetime_secs / SECS_PER_MIN
    ),
    max_failed_login_attempts: s.lockout.max_failed_login_attempts,
    lockout_duration_min: Math.round(
      s.lockout.lockout_duration_secs / SECS_PER_MIN
    ),
    access_token_lifetime_min: Math.round(
      s.token.access_token_lifetime_secs / SECS_PER_MIN
    ),
    refresh_token_lifetime_days: Math.round(
      s.token.refresh_token_lifetime_secs / SECS_PER_DAY
    ),
    email_verification_required: s.email.email_verification_required,
    default_cert_validity_days: s.certificate.default_cert_validity_days,
    server_cert_allowed_names: readServerCertAllowedNames(s),
    admin_notifications_enabled: s.notification.admin_notifications_enabled,
    // Optional on the wire so a server older than the field still types: fall
    // back to the same `preferred` that server would apply anyway.
    webauthn_user_verification:
      s.webauthn?.webauthn_user_verification ?? "preferred",
    ...readOpaquePolicy(s),
    // T21.4 — optional on the wire for the same reason as `webauthn`; falls
    // back to the server's own defaults (I1).
    dynamic_registration: s.oidc?.dynamic_registration ?? "disabled",
    dcr_allowed_scopes: s.oidc?.dcr_allowed_scopes ?? [],
    dcr_allowed_redirect_hosts: s.oidc?.dcr_allowed_redirect_hosts ?? [],
    external_client_allowed_resources:
      s.oidc?.external_client_allowed_resources ?? [],
    dcr_max_clients: s.oidc?.dcr_max_clients ?? DEFAULT_DCR_MAX_CLIENTS,
    dcr_unused_client_ttl_days:
      s.oidc?.dcr_unused_client_ttl_days ?? DEFAULT_DCR_UNUSED_CLIENT_TTL_DAYS,
    // T21.5 — same fallback, same reason: a server older than the field sends
    // no `cimd`, and the shipped default is `enabled: false`.
    cimd: s.oidc?.cimd ?? DEFAULT_CIMD_POLICY,
    saml_idp_enabled: readOidcPolicy(s).saml_idp_enabled,
    ssf_enabled: readOidcPolicy(s).ssf_enabled,
  };
}

const SURFACE_KEYS: SurfaceKey[] = ["saml_idp_enabled", "ssf_enabled"];

/** Said after a save that switched a surface on and the read-back is still off. */
const HELD_OFF_NOTICE =
  "saved — the organization has this surface off; it stays off until an organization administrator turns it on.";

/** One save: the override to PUT, and the surfaces this save switched on. */
interface SaveRequest {
  payload: TenantSettingsOverride;
  turnedOn: SurfaceKey[];
}

/** What `toOverride` needs to know about the two disable-only switches. */
interface SurfaceContext {
  /** The merged value `GET /settings` returned when the form was seeded. */
  effective: Pick<SettingsForm, SurfaceKey>;
  /** The tenant's own stored override, or `null` when it has none (404). */
  override: TenantSettingsOverride | null;
}

/**
 * The value to send for one disable-only switch, or `undefined` to omit it
 * (= inherit the organization's value).
 *
 * `PUT /settings` replaces the tenant's override, so omitting a field the
 * override already carries drops it; sending one it does not carry writes a new
 * one. Hence:
 *
 * - **Switched off** (form `false`): sent when the administrator changed it, or
 *   when the override already carries the field. A `false` that is merely the
 *   organization's, on a tenant with no override of its own, is not sent.
 * - **Switched on** (form `true`): omitted when the administrator changed it. A
 *   tenant can only enable what the organization has on, so `true` *is* the
 *   inherited value; omitting it drops the tenant's `false` and the surface
 *   then follows the organization, rather than being pinned `true` and refused
 *   or clamped should the organization turn it off. An unchanged `true` is sent
 *   only if the override already carries it.
 */
function surfaceOverride(
  key: SurfaceKey,
  value: boolean,
  { effective, override }: SurfaceContext
): boolean | undefined {
  const changed = value !== effective[key];
  const carried = override?.[key] !== undefined;
  if (!value) return changed || carried ? false : undefined;
  if (changed) return undefined;
  return override?.[key] === true ? true : undefined;
}

/**
 * A duration field in seconds. An unedited field keeps the stored seconds: the
 * form rounds to minutes or days, and a server value need not be whole ones, so
 * converting back would change the policy without anyone asking (TA-67).
 */
function toSecs(value: number, unit: number, stored: number): number {
  return value === Math.round(stored / unit) ? stored : value * unit;
}

/**
 * The override to PUT: the stored one with the form's fields (in seconds)
 * applied. The request replaces the override, so whatever the form does not
 * show has to be sent back as stored.
 */
function toOverride(
  f: SettingsForm,
  stored: SecuritySettings,
  surfaces: SurfaceContext
): TenantSettingsOverride {
  const saml = surfaceOverride(
    "saml_idp_enabled",
    f.saml_idp_enabled,
    surfaces
  );
  const ssf = surfaceOverride("ssf_enabled", f.ssf_enabled, surfaces);
  const kept = { ...surfaces.override };
  // Omitting a switch means "inherit", which `surfaceOverride` decides.
  delete kept.saml_idp_enabled;
  delete kept.ssf_enabled;
  return {
    ...kept,
    min_length: f.min_length,
    require_uppercase: f.require_uppercase,
    require_lowercase: f.require_lowercase,
    require_digits: f.require_digits,
    require_symbols: f.require_symbols,
    password_history_count: f.password_history_count,
    hibp_check_enabled: f.hibp_check_enabled,
    mfa_enforced: f.mfa_enforced,
    mfa_challenge_lifetime_secs: toSecs(
      f.mfa_challenge_lifetime_min,
      SECS_PER_MIN,
      stored.mfa.mfa_challenge_lifetime_secs
    ),
    max_failed_login_attempts: f.max_failed_login_attempts,
    lockout_duration_secs: f.lockout_duration_min * SECS_PER_MIN,
    access_token_lifetime_secs: toSecs(
      f.access_token_lifetime_min,
      SECS_PER_MIN,
      stored.token.access_token_lifetime_secs
    ),
    refresh_token_lifetime_secs: toSecs(
      f.refresh_token_lifetime_days,
      SECS_PER_DAY,
      stored.token.refresh_token_lifetime_secs
    ),
    email_verification_required: f.email_verification_required,
    default_cert_validity_days: f.default_cert_validity_days,
    server_cert_allowed_names: cleanAllowedNames(f.server_cert_allowed_names),
    admin_notifications_enabled: f.admin_notifications_enabled,
    opaque_mode: f.opaque_mode,
    opaque_suite: f.opaque_suite,
    opaque_ksf: f.opaque_ksf,
    webauthn_user_verification: f.webauthn_user_verification,
    dynamic_registration: f.dynamic_registration,
    dcr_allowed_scopes: f.dcr_allowed_scopes,
    dcr_allowed_redirect_hosts: f.dcr_allowed_redirect_hosts,
    external_client_allowed_resources: f.external_client_allowed_resources,
    dcr_max_clients: f.dcr_max_clients,
    dcr_unused_client_ttl_days: f.dcr_unused_client_ttl_days,
    cimd: f.cimd,
    ...(saml === undefined ? {} : { saml_idp_enabled: saml }),
    ...(ssf === undefined ? {} : { ssf_enabled: ssf }),
  };
}

// ─── Toggle checkbox component ───────────────────────────────────────────────

interface ToggleFieldProps {
  id: string;
  label: string;
  description?: string;
  descriptionId?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}

function ToggleField({
  id,
  label,
  description,
  descriptionId,
  checked,
  disabled,
  onChange,
}: ToggleFieldProps) {
  return (
    <label
      htmlFor={id}
      className="flex items-start gap-3 cursor-pointer select-none"
    >
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-describedby={descriptionId}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 rounded border-primary/40 bg-white/5 text-primary focus:ring-primary/40 disabled:opacity-50 disabled:cursor-not-allowed"
      />
      <div className="min-w-0">
        <span className="text-sm text-foreground">{label}</span>
        {description && (
          <p id={descriptionId} className="text-xs text-muted-foreground mt-0.5">
            {description}
          </p>
        )}
      </div>
    </label>
  );
}

// ─── SettingsPage ────────────────────────────────────────────────────────────

export function SettingsPage() {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [formOverrides, setFormOverrides] = useState<Partial<SettingsForm>>({});
  const [feedback, setFeedback] = useState<{
    type: "success" | "error" | "notice";
    message: string;
  } | null>(null);

  const {
    data: settings,
    isLoading,
    error: loadError,
  } = useQuery({
    queryKey: ["system-settings"],
    queryFn: settingsService.getSettings,
  });

  // The tenant's own sparse override, which is what tells "the organization
  // turned this surface off" from "this tenant did": `GET /settings` returns
  // only the merged value, and the organization baseline is not readable here.
  const tenantId = useAuthStore((s) => s.user?.tenant_id);
  const overrideQuery = useQuery({
    queryKey: ["tenant-settings-override", tenantId],
    queryFn: () => settingsService.getTenantOverride(tenantId ?? ""),
    enabled: !!tenantId,
  });
  // `undefined` while loading, reloading or failed: a save would then drop what
  // it cannot see, so there is none.
  const storedOverride =
    overrideQuery.isSuccess && !overrideQuery.isFetching
      ? overrideQuery.data
      : undefined;

  // Derive form state from query data + local overrides (no useEffect needed).
  const form = useMemo<SettingsForm | null>(() => {
    if (!settings) return null;
    return { ...toForm(settings), ...formOverrides };
  }, [settings, formOverrides]);

  const updateMutation = useMutation({
    mutationFn: ({ payload }: SaveRequest) =>
      settingsService.updateSettings(payload),
    onSuccess: async (_saved, { turnedOn }) => {
      void queryClient.invalidateQueries({
        queryKey: ["tenant-settings-override"],
      });
      void queryClient.invalidateQueries({ queryKey: ["ssf-streams"] });
      setFormOverrides({});
      setEditing(false);
      setFeedback({
        type: "success",
        message: "Settings saved successfully.",
      });
      // The refetch is what says whether the switch took: a tenant can only
      // enable what the organization has on, so a surface switched on under an
      // organization `false` saves, drops the tenant's own `false`, and still
      // reads back `false`. Say so, rather than let the save look like it worked.
      let message = "Settings saved successfully.";
      let type: "success" | "notice" = "success";
      let refetched = true;
      try {
        await queryClient.invalidateQueries({ queryKey: ["system-settings"] });
      } catch {
        refetched = false;
      }
      const state = queryClient.getQueryState<SecuritySettings>([
        "system-settings",
      ]);
      // A failed refetch leaves the previous (pre-save) data in place; it says
      // nothing about the organization, so it must not produce the notice.
      if (
        refetched &&
        state?.status === "success" &&
        state.data &&
        !state.isInvalidated
      ) {
        const fresh = readOidcPolicy(state.data);
        const held = turnedOn.filter((key) => !fresh[key]);
        if (held.length > 0) {
          type = "notice";
          message = held
            .map((key) => `${SURFACE_LABELS[key]}: ${HELD_OFF_NOTICE}`)
            .join(" ");
        }
      }
      setFeedback({ type, message });
      setTimeout(() => setFeedback(null), type === "notice" ? 10000 : 4000);
    },
    onError: (err: unknown) => {
      // The 400 from `validate_tenant_override` lists exactly which field was
      // below the org baseline; that text is the whole value of the response.
      // A `409` that lost to another request's write (the tenant's directory
      // was enabled since this page read it) is worded as every lost write is.
      setFeedback({
        type: "error",
        message:
          staleWriteMessage(err) ??
          getApiErrorMessage(
            err,
            err instanceof Error
              ? err.message
              : "Failed to save settings. Please try again."
          ),
      });
    },
  });

  function setField<K extends keyof SettingsForm>(
    key: K,
    value: SettingsForm[K]
  ) {
    setFormOverrides((prev) => ({ ...prev, [key]: value }));
  }

  function handleSave() {
    if (!form || storedOverride === undefined) return;
    setFeedback(null);
    // T21.4 — both D3 and the sensitive-scope interlock are hard refusals on
    // the backend (400), not tighten-only advisories like OPAQUE/WebAuthn
    // above, so this blocks the save rather than merely warning.
    const dcrError = validateDcrPolicy(form);
    if (dcrError) {
      setFeedback({ type: "error", message: dcrError });
      return;
    }
    // T21.5 — the same class of refusal, and the same handling: both CIMD
    // interlocks and every bound are hard 400s server-side. The card already
    // renders each one under the field it names; this is the second door, so a
    // save cannot slip past a refusal the operator scrolled away from.
    const cimdErrors = validateCimdPolicy({
      external_client_allowed_resources: form.external_client_allowed_resources,
      cimd: form.cimd,
    });
    if (cimdErrors.length > 0) {
      setFeedback({ type: "error", message: cimdErrors[0].message });
      return;
    }
    const effective = readOidcPolicy(settings!);
    updateMutation.mutate({
      payload: toOverride(form, settings!, {
        effective,
        override: storedOverride,
      }),
      // Switched on by this save: off when the form was seeded, on now.
      turnedOn: SURFACE_KEYS.filter((key) => form[key] && !effective[key]),
    });
  }

  function handleCancel() {
    setFormOverrides({});
    setEditing(false);
    setFeedback(null);
  }

  function handleEdit() {
    setFeedback(null);
    setEditing(true);
  }

  // ── Loading state ────────────────────────────────────────────────────────

  if (isLoading || !form) {
    if (loadError) {
      // fall through to error block below
    } else {
      return (
        <div className="flex items-center justify-center py-24">
          <Loader2 className="animate-spin text-primary" size={32} />
        </div>
      );
    }
  }

  // ── Error state ──────────────────────────────────────────────────────────

  if (loadError || !form) {
    return (
      <div
        role="alert"
        className="flex items-center gap-2 p-4 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
      >
        <AlertCircle size={16} />
        <span>
          Failed to load system settings. Please refresh the page.
        </span>
      </div>
    );
  }

  const data = form;
  // T21.5 — every CIMD refusal is already rendered under the field it names, so
  // the button that would send them is disabled rather than left to fail. The
  // DCR card keeps its save-time refusal: its two interlocks were shipped that
  // way and their tests pin it.
  const cimdRefused =
    validateCimdPolicy({
      external_client_allowed_resources: data.external_client_allowed_resources,
      cimd: data.cimd,
    }).length > 0;
  // The advisory compares against the *loaded effective* policy, which is the
  // only thing this endpoint exposes — the org baseline is not readable here.
  const effectiveOpaque = readOpaquePolicy(settings);
  const surfaceLayers = Object.fromEntries(
    (["saml_idp_enabled", "ssf_enabled"] as const).map((key) => [
      key,
      surfaceLayer(
        readOidcPolicy(settings!)[key],
        overrideQuery.data?.[key],
        overrideQuery.isSuccess
      ),
    ])
  ) as Record<SurfaceKey, SurfaceLayer>;

  // ── Render ───────────────────────────────────────────────────────────────

  return (
    <div className="space-y-6 max-w-3xl">
      <PageHeader
        title="Settings"
        description="Configure tenant security policies. Values may only be made more restrictive than the organization baseline."
        action={
          !editing ? (
            <Button variant="outline" size="sm" onClick={handleEdit}>
              <Pencil size={14} aria-hidden="true" />
              Edit Settings
            </Button>
          ) : undefined
        }
      />

      {/* Feedback alert */}
      {feedback && (
        <div
          role="alert"
          className={
            feedback.type === "success"
              ? "flex items-center gap-2 p-3 rounded-md bg-emerald-400/10 border border-emerald-400/30 text-emerald-400 text-sm"
              : feedback.type === "notice"
                ? "flex items-center gap-2 p-3 rounded-md bg-amber-400/10 border border-amber-400/30 text-amber-400 text-sm"
                : "flex items-center gap-2 p-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
          }
        >
          {feedback.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      {/* ── Password Policy ────────────────────────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Shield size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">Password Policy</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {editing ? (
            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="min_length">Password minimum length</Label>
                <Input
                  id="min_length"
                  type="number"
                  min={8}
                  max={128}
                  value={data.min_length}
                  onChange={(e) =>
                    setField("min_length", Number(e.target.value))
                  }
                />
                <p className="text-xs text-muted-foreground">
                  Without enforced MFA, new passwords need at least 15
                  characters.
                </p>
              </div>

              <ToggleField
                id="require_uppercase"
                label="Require uppercase letter"
                checked={data.require_uppercase}
                onChange={(v) => setField("require_uppercase", v)}
              />
              <ToggleField
                id="require_lowercase"
                label="Require lowercase letter"
                checked={data.require_lowercase}
                onChange={(v) => setField("require_lowercase", v)}
              />
              <ToggleField
                id="require_digits"
                label="Require digit"
                checked={data.require_digits}
                onChange={(v) => setField("require_digits", v)}
              />
              <ToggleField
                id="require_symbols"
                label="Require symbol"
                checked={data.require_symbols}
                onChange={(v) => setField("require_symbols", v)}
              />
              <ToggleField
                id="hibp_check_enabled"
                label="Check passwords against breach database (HIBP)"
                description="Reject passwords known to be compromised."
                checked={data.hibp_check_enabled}
                onChange={(v) => setField("hibp_check_enabled", v)}
              />

              <div className="space-y-2">
                <Label htmlFor="password_history_count">
                  Password history count
                </Label>
                <Input
                  id="password_history_count"
                  type="number"
                  min={0}
                  max={50}
                  value={data.password_history_count}
                  onChange={(e) =>
                    setField(
                      "password_history_count",
                      Number(e.target.value)
                    )
                  }
                />
              </div>
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <NumberDisplay
                label="Password minimum length"
                value={data.min_length}
                unit="characters"
              />
              <BooleanDisplay
                label="Require uppercase"
                enabled={data.require_uppercase}
              />
              <BooleanDisplay
                label="Require lowercase"
                enabled={data.require_lowercase}
              />
              <BooleanDisplay
                label="Require digit"
                enabled={data.require_digits}
              />
              <BooleanDisplay
                label="Require symbol"
                enabled={data.require_symbols}
              />
              <BooleanDisplay
                label="HIBP breach check"
                enabled={data.hibp_check_enabled}
              />
              <NumberDisplay
                label="Password history count"
                value={data.password_history_count}
                unit="passwords"
              />
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── Lockout & Tokens ───────────────────────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Clock size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">Lockout & Tokens</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {editing ? (
            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="max_failed_login_attempts">
                  Max failed login attempts
                </Label>
                <Input
                  id="max_failed_login_attempts"
                  type="number"
                  min={1}
                  max={100}
                  value={data.max_failed_login_attempts}
                  onChange={(e) =>
                    setField(
                      "max_failed_login_attempts",
                      Number(e.target.value)
                    )
                  }
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="lockout_duration_min">
                  Account lockout duration (minutes)
                </Label>
                <Input
                  id="lockout_duration_min"
                  type="number"
                  min={1}
                  max={1440}
                  value={data.lockout_duration_min}
                  onChange={(e) =>
                    setField("lockout_duration_min", Number(e.target.value))
                  }
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="access_token_lifetime_min">
                  Access token lifetime (minutes)
                </Label>
                <Input
                  id="access_token_lifetime_min"
                  aria-describedby="access_token_lifetime_min-note"
                  type="number"
                  min={1}
                  max={1440}
                  value={data.access_token_lifetime_min}
                  onChange={(e) =>
                    setField(
                      "access_token_lifetime_min",
                      Number(e.target.value)
                    )
                  }
                />
                <p id="access_token_lifetime_min-note" className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.accessTokenLifetime}
                </p>
              </div>

              <div className="space-y-2">
                <Label htmlFor="refresh_token_lifetime_days">
                  Refresh token lifetime (days)
                </Label>
                <Input
                  id="refresh_token_lifetime_days"
                  aria-describedby="refresh_token_lifetime_days-note"
                  type="number"
                  min={1}
                  max={365}
                  value={data.refresh_token_lifetime_days}
                  onChange={(e) =>
                    setField(
                      "refresh_token_lifetime_days",
                      Number(e.target.value)
                    )
                  }
                />
                <p id="refresh_token_lifetime_days-note" className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.refreshTokenLifetime}
                </p>
              </div>
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <NumberDisplay
                label="Max failed login attempts"
                value={data.max_failed_login_attempts}
                unit="attempts"
              />
              <NumberDisplay
                label="Account lockout duration"
                value={data.lockout_duration_min}
                unit="minutes"
              />
              <div>
                <NumberDisplay
                  label="Access token lifetime"
                  value={data.access_token_lifetime_min}
                  unit="minutes"
                />
                <p className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.accessTokenLifetime}
                </p>
              </div>
              <div>
                <NumberDisplay
                  label="Refresh token lifetime"
                  value={data.refresh_token_lifetime_days}
                  unit="days"
                />
                <p className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.refreshTokenLifetime}
                </p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── MFA Settings ───────────────────────────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Smartphone size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">MFA Settings</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {editing ? (
            <div className="space-y-4">
              <ToggleField
                id="mfa_enforced"
                label="Require MFA for all users"
                description="When enabled, users must configure at least one MFA method to access the system."
                checked={data.mfa_enforced}
                onChange={(v) => setField("mfa_enforced", v)}
              />
              <div className="space-y-2">
                <Label htmlFor="mfa_challenge_lifetime_min">
                  MFA challenge lifetime (minutes)
                </Label>
                <Input
                  id="mfa_challenge_lifetime_min"
                  aria-describedby="mfa_challenge_lifetime_min-note"
                  type="number"
                  min={1}
                  max={60}
                  value={data.mfa_challenge_lifetime_min}
                  onChange={(e) =>
                    setField(
                      "mfa_challenge_lifetime_min",
                      Number(e.target.value)
                    )
                  }
                />
                <p id="mfa_challenge_lifetime_min-note" className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.mfaChallengeLifetime}
                </p>
              </div>
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <BooleanDisplay label="MFA required" enabled={data.mfa_enforced} />
              <div>
                <NumberDisplay
                  label="MFA challenge lifetime"
                  value={data.mfa_challenge_lifetime_min}
                  unit="minutes"
                />
                <p className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.mfaChallengeLifetime}
                </p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── OPAQUE (RFC 9807) ──────────────────────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <KeyRound size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">OPAQUE (RFC 9807)</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground mb-4">
            An augmented PAKE: the password never leaves the browser, not even
            over TLS. This tenant inherits its organization's baseline and may
            only tighten it.
          </p>
          {editing ? (
            <OpaquePolicyFields
              idPrefix="tenant"
              value={{
                opaque_mode: data.opaque_mode,
                opaque_suite: data.opaque_suite,
                opaque_ksf: data.opaque_ksf,
              }}
              onChange={(next) =>
                setFormOverrides((prev) => ({ ...prev, ...next }))
              }
              warning={opaqueRelaxationWarning(
                {
                  opaque_mode: data.opaque_mode,
                  opaque_suite: data.opaque_suite,
                  opaque_ksf: data.opaque_ksf,
                },
                effectiveOpaque
              )}
            />
          ) : (
            <OpaquePolicySummary
              value={{
                opaque_mode: data.opaque_mode,
                opaque_suite: data.opaque_suite,
                opaque_ksf: data.opaque_ksf,
              }}
            />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <KeyRound size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">WebAuthn</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground mb-4">
            How hard an authenticator must prove <em>who</em> is present. This
            tenant inherits its organization's baseline and may only tighten it.
          </p>
          {editing ? (
            <div className="space-y-2">
              <Label htmlFor="tenant-webauthn-uv">User verification</Label>
              <select
                id="tenant-webauthn-uv"
                className="w-full rounded border border-white/20 bg-transparent px-3 py-2 text-sm"
                value={data.webauthn_user_verification}
                onChange={(e) =>
                  setFormOverrides((prev) => ({
                    ...prev,
                    webauthn_user_verification: e.target
                      .value as WebauthnUserVerification,
                  }))
                }
              >
                <option value="discouraged">
                  Discouraged — do not ask for a PIN
                </option>
                <option value="preferred">
                  Preferred — ask, accept either way (default)
                </option>
                <option value="required">
                  Required — refuse keys that cannot verify
                </option>
              </select>
              <p className="text-xs text-muted-foreground">
                {WEBAUTHN_UV_HELP[data.webauthn_user_verification]}
              </p>
            </div>
          ) : (
            <div className="space-y-1">
              <p className="text-sm">
                User verification:{" "}
                <span className="font-medium">
                  {data.webauthn_user_verification}
                </span>
              </p>
              <p className="text-xs text-muted-foreground">
                {WEBAUTHN_UV_HELP[data.webauthn_user_verification]}
              </p>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── Email & Certificates & Notifications ───────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Bell size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              Email, Certificates & Notifications
            </CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {editing ? (
            <div className="space-y-4">
              <ToggleField
                id="email_verification_required"
                label="Require email verification"
                description={SETTING_EFFECT.emailVerificationRequired}
                descriptionId="email_verification_required-note"
                checked={data.email_verification_required}
                onChange={(v) => setField("email_verification_required", v)}
              />
              <div className="space-y-2">
                <Label htmlFor="default_cert_validity_days">
                  Default certificate validity (days)
                </Label>
                <Input
                  id="default_cert_validity_days"
                  type="number"
                  min={1}
                  max={3650}
                  value={data.default_cert_validity_days}
                  onChange={(e) =>
                    setField(
                      "default_cert_validity_days",
                      Number(e.target.value)
                    )
                  }
                />
              </div>
              <ToggleField
                id="admin_notifications_enabled"
                label="Admin notifications"
                description={SETTING_EFFECT.adminNotifications}
                descriptionId="admin_notifications_enabled-note"
                checked={data.admin_notifications_enabled}
                onChange={(v) => setField("admin_notifications_enabled", v)}
              />
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <BooleanDisplay
                  label="Email verification required"
                  enabled={data.email_verification_required}
                />
                <p className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.emailVerificationRequired}
                </p>
              </div>
              <NumberDisplay
                label="Default certificate validity"
                value={data.default_cert_validity_days}
                unit="days"
              />
              <div>
                <BooleanDisplay
                  label="Admin notifications"
                  enabled={data.admin_notifications_enabled}
                />
                <p className="text-xs text-muted-foreground">
                  {SETTING_EFFECT.adminNotifications}
                </p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── Server certificate names (S-7b) ─────────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <ServerIcon size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">Server Certificate Names</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          {editing ? (
            <ServerNamesFields
              idPrefix="tenant"
              scope="tenant"
              value={data.server_cert_allowed_names}
              onChange={(v) => setField("server_cert_allowed_names", v)}
            />
          ) : (
            // The list the server read back — the intersection of this
            // tenant's override and the organization baseline — never one
            // computed here.
            <ServerNamesSummary
              scope="tenant"
              value={readServerCertAllowedNames(settings!)}
            />
          )}
        </CardContent>
      </Card>

      {/* ── WebAuthn Attestation Policy (X3) ───────────────────────────── */}
      {/* This has its own admin-permission pair (webauthn_policy:read/write,
          deliberately not settings:get/update — see the handler module's
          docs) and its own page: mode, AAGUID allow/block lists, the
          compliance report, and MDS status don't fit this page's flat
          toggle-grid shape, and an admin with settings:update should not
          automatically be able to change which security keys a tenant
          accepts. */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Fingerprint size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              WebAuthn Attestation Policy
            </CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground mb-4">
            Restrict which security key or passkey models may register,
            backed by the FIDO Metadata Service. Default is unchanged: every
            authenticator is accepted until this is opted into.
          </p>
          <Link
            to="/settings/webauthn-attestation-policy"
            className="inline-flex items-center gap-1 text-sm text-primary hover:underline"
          >
            Manage attestation policy
            <ChevronRight size={14} aria-hidden="true" />
          </Link>
        </CardContent>
      </Card>

      {/* ── Dynamic Client Registration (T21.4, RFC 7591) ──────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <UserPlus size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              Dynamic Client Registration
            </CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground mb-4">
            Let a client register itself at <code>POST /oauth2/register</code>{" "}
            (RFC 7591) instead of an administrator creating it. Off by
            default: this tenant registers no client it did not create, and
            the endpoint answers <code>403</code> on every request. This
            tenant inherits its organization's baseline and may only tighten
            it.
          </p>
          {editing ? (
            <DcrPolicyFields
              value={{
                dynamic_registration: data.dynamic_registration,
                dcr_allowed_scopes: data.dcr_allowed_scopes,
                dcr_allowed_redirect_hosts: data.dcr_allowed_redirect_hosts,
                external_client_allowed_resources:
                  data.external_client_allowed_resources,
                dcr_max_clients: data.dcr_max_clients,
                dcr_unused_client_ttl_days: data.dcr_unused_client_ttl_days,
              }}
              onChange={(next) =>
                setFormOverrides((prev) => ({ ...prev, ...next }))
              }
            />
          ) : (
            <DcrPolicySummary
              value={{
                dynamic_registration: data.dynamic_registration,
                dcr_allowed_scopes: data.dcr_allowed_scopes,
                dcr_allowed_redirect_hosts: data.dcr_allowed_redirect_hosts,
                external_client_allowed_resources:
                  data.external_client_allowed_resources,
                dcr_max_clients: data.dcr_max_clients,
                dcr_unused_client_ttl_days: data.dcr_unused_client_ttl_days,
              }}
            />
          )}
        </CardContent>
      </Card>

      {/* ── Client ID metadata documents (T21.5) ───────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <Globe size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              Client ID Metadata Documents
            </CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground mb-4">
            Accept a <code>client_id</code> that is an <code>https</code> URL
            and fetch the JSON document published there as the client&rsquo;s
            registration — how a desktop MCP client is the same client at every
            deployment it talks to, with nothing registered in advance. Off by
            default: a URL-shaped <code>client_id</code> is then an unknown
            client and nothing is fetched. This tenant inherits its
            organization&rsquo;s posture whole and may only tighten it.
          </p>
          {editing ? (
            <CimdPolicyFields
              idPrefix="tenant"
              value={data.cimd}
              externalResources={data.external_client_allowed_resources}
              onChange={(cimd) => setField("cimd", cimd)}
              orderingNote={
                <>
                  A tenant may turn this <em>off</em>, never on: enabling it is
                  a decision taken where the outbound fetch is paid for, so the
                  organization baseline has to have it on first.
                </>
              }
            />
          ) : (
            <CimdPolicySummary value={data.cimd} />
          )}
        </CardContent>
      </Card>

      {/* ── Identity and event surfaces (G-2, G-5; P23W4-07) ───────────── */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <RadioTower size={18} className="text-primary" aria-hidden="true" />
            <CardTitle className="text-base">
              SAML Identity Provider &amp; Security Events
            </CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <SurfaceSwitches
            idPrefix="tenant"
            scope="tenant"
            editing={editing}
            value={{
              saml_idp_enabled: data.saml_idp_enabled,
              ssf_enabled: data.ssf_enabled,
            }}
            onChange={(patch) =>
              setFormOverrides((prev) => ({ ...prev, ...patch }))
            }
            layers={surfaceLayers}
            ssfInactiveReason={settings?.oidc?.ssf_inactive_reason}
          />
          <div className="mt-4 flex flex-wrap gap-4 text-sm">
            <Link to="/saml" className="text-primary hover:underline">
              SAML service providers
            </Link>
            <Link to="/ssf" className="text-primary hover:underline">
              SSF streams
            </Link>
          </div>
        </CardContent>
      </Card>

      {/* ── Action bar (edit mode) ─────────────────────────────────────── */}
      {editing && overrideQuery.isError && (
        <p role="alert" className="text-sm text-destructive">
          The tenant&rsquo;s stored overrides could not be loaded, so nothing can
          be saved. Reload the page to try again.
        </p>
      )}
      {editing && (
        <div className="flex gap-3 pt-2">
          <Button
            onClick={handleSave}
            disabled={
              updateMutation.isPending ||
              cimdRefused ||
              storedOverride === undefined
            }
            size="sm"
          >
            {updateMutation.isPending ? (
              <>
                <Loader2
                  size={14}
                  className="animate-spin"
                  aria-hidden="true"
                />
                Saving...
              </>
            ) : (
              <>
                <Settings size={14} aria-hidden="true" />
                Save Settings
              </>
            )}
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={handleCancel}
            disabled={updateMutation.isPending}
          >
            <X size={14} aria-hidden="true" />
            Cancel
          </Button>
        </div>
      )}
    </div>
  );
}
