import api from "@/lib/api";
import { getApiErrorReasonCode, getApiErrorStatus } from "@/lib/apiError";
import type { AccountProof } from "@/services/factorProof";
import type { ProviderAnswer } from "@/services/ssoLogin";

/**
 * Linking a sign-in provider to an account that already exists (U-2b).
 *
 * Two audiences, two halves:
 *
 * - **The signed-in person** (`/api/v1/users/me/federation-links…`): list the
 *   providers linked to their own account, start a browser link, complete it on
 *   the SSO callback route, and remove a link. A change needs proof of the
 *   person: their current password or, for an account without one, a step-up
 *   token from signing in again at a provider that is already linked (H-134).
 *   The server binds the provider identity to the account whose session started
 *   the link and to nobody else.
 * - **An administrator** (`/api/v1/users/{id}/federation-link-invitations`,
 *   `users:update`): mail a user a single-use, seven-day invitation that leads
 *   into the same self-service flow once they have signed in. An administrator
 *   never enters a provider subject by hand.
 *
 * Paths are written out in full for `src/test/apiRoutes.test.ts`, which checks
 * every literal against the server's OpenAPI document.
 */

/** A provider linked to the caller's own account. */
export interface LinkedProvider {
  id: string;
  federation_config_id: string;
  provider_name: string;
  provider_kind: string;
  external_email: string | null;
  /**
   * Which provider account this is: its email, or a masked subject when the
   * provider shared none. Shown before a link is declared done.
   */
  external_account: string;
  created_at: string;
  /** False when this provider cannot confirm a sign-in (absent on older servers). */
  can_step_up?: boolean;
}

/** A provider of the caller's tenant (or its organization) they could link. */
export interface LinkableProvider {
  id: string;
  provider_name: string;
  provider_kind: string;
  protocol: string;
  /** OIDC (except Apple) and OAuth2 providers link through the browser. */
  linkable_in_browser: boolean;
  /** Providers with native client IDs configured accept an app's ID token. */
  linkable_with_native_token: boolean;
}

/** How this account confirms a change to its linked providers (H-134). */
export type StepUpMethod = "password" | "provider" | "unavailable";

/** With `unavailable`: how the person can get a password. */
export type FirstPassword = "reset_mail" | "verify_email_first" | "administrator";

/** One proof per request, chosen by what the account has, and its second factor. */
export type LinkProof = AccountProof;

export interface MyFederationLinks {
  links: LinkedProvider[];
  providers: LinkableProvider[];
  /** Absent on a server without the step-up, which always means `password`. */
  step_up?: StepUpMethod;
  first_password?: FirstPassword;
  /**
   * The account is managed by a provider (LINK-MANAGED): the person removes no
   * provider, and adds one only with an administrator's invitation. Absent on
   * an older server, which means `false`.
   */
  managed?: boolean;
}

/** What a managed account is told, on the listing and on a refused change. */
export const MANAGED_ACCOUNT_MESSAGE =
  "Your organization manages your sign-in providers. An administrator can remove one, or invite you to link another.";

/** The `403` every change of a managed account's providers answers with. */
export function isManagedRefusal(err: unknown): boolean {
  return getApiErrorStatus(err) === 403 && getApiErrorReasonCode(err) === "managed_by_provider";
}

/** `step_up_token` is a credential: keep it in memory only. */
export interface StepUpResponse {
  step_up_token: string;
  expires_in_secs: number;
}

export interface StartLinkResponse {
  authorize_url: string;
  state: string;
  expires_in_secs: number;
}

export interface LinkResult {
  link: LinkedProvider;
  /** True when this identity was already linked to the caller (no change). */
  already_linked: boolean;
}

export interface LinkInvitation {
  id: string;
  user_id: string;
  federation_config_id: string;
  expires_at: string;
  mail_sent: boolean;
}

/**
 * Before a completion that spends a single-use state and code, which `lib/api`
 * therefore never replays: one cheap authenticated read, whose 401 the
 * interceptor answers by renewing the session. If it fails, nothing is spent.
 */
const ensureSession = () => api.get("/api/v1/auth/me");

export const federationLinksService = {
  listMine: (): Promise<MyFederationLinks> =>
    api
      .get<MyFederationLinks>("/api/v1/users/me/federation-links")
      .then((r) => ({
        links: r.data.links ?? [],
        providers: r.data.providers ?? [],
        step_up: r.data.step_up,
        first_password: r.data.first_password,
        managed: r.data.managed ?? false,
      })),

  start: (
    body: {
      federation_config_id: string;
      redirect_uri: string;
      invitation_token?: string;
    } & LinkProof,
  ): Promise<StartLinkResponse> =>
    api
      .post<StartLinkResponse>("/api/v1/users/me/federation-links/start", body)
      .then((r) => r.data),

  complete: async (
    state: string,
    code: string,
    answer: ProviderAnswer,
  ): Promise<LinkResult> => {
    await ensureSession();
    const r = await api.post<LinkResult>("/api/v1/users/me/federation-links/complete", {
      state,
      code,
      ...answer,
    });
    return r.data;
  },

  /** Needs the same proof as a link (U-bundle review L3). */
  unlink: (linkId: string, proof: LinkProof): Promise<void> =>
    api
      .delete(`/api/v1/users/me/federation-links/${linkId}`, { data: proof })
      .then(() => undefined),

  /** A new sign-in at the linked provider `link_id`, to confirm a change. */
  startStepUp: (body: {
    link_id: string;
    redirect_uri: string;
  }): Promise<StartLinkResponse> =>
    api
      .post<StartLinkResponse>("/api/v1/users/me/federation-links/step-up/start", body)
      .then((r) => r.data),

  completeStepUp: async (
    state: string,
    code: string,
    answer: ProviderAnswer,
  ): Promise<StepUpResponse> => {
    await ensureSession();
    const r = await api.post<StepUpResponse>("/api/v1/users/me/federation-links/step-up/complete", {
      state,
      code,
      ...answer,
    });
    return r.data;
  },

  /** `users:update`. Mails the user; the token never reaches this client. */
  invite: (userId: string, federationConfigId: string): Promise<LinkInvitation> =>
    api
      .post<LinkInvitation>(
        `/api/v1/users/${userId}/federation-link-invitations`,
        { federation_config_id: federationConfigId },
      )
      .then((r) => r.data),
};

// ─── Per-tab records ──────────────────────────────────────────────────────────

/**
 * The link the browser left to complete at a provider.
 *
 * Links come back to the same `/auth/sso/callback` route as sign-ins. The
 * server already refuses to let a link's state complete a sign-in (and the
 * reverse), so this record only tells the callback page which endpoint to
 * post to — and only when the arrival carries the same `state`.
 */
export interface PendingLink {
  state: string;
  providerName: string;
}

const PENDING_LINK_KEY = "axiam.federationLink.pending";
const INVITATION_KEY = "axiam.federationLink.invitation";
const MAX_STATE_LEN = 512;

export function rememberPendingLink(pending: PendingLink): void {
  try {
    sessionStorage.setItem(PENDING_LINK_KEY, JSON.stringify(pending));
  } catch {
    // Storage disabled: the callback then treats the arrival as a sign-in,
    // which the server refuses for a link state — the person sees an error
    // and can retry, nothing is linked to the wrong account.
  }
}

/**
 * The pending link, removed from storage, if (and only if) `state` is the one
 * it was stored for. A foreign or stale arrival gets `null`.
 */
export function takePendingLink(state: string | null): PendingLink | null {
  try {
    const raw = sessionStorage.getItem(PENDING_LINK_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingLink>;
    if (
      typeof parsed.state !== "string" ||
      parsed.state.length === 0 ||
      parsed.state.length > MAX_STATE_LEN ||
      parsed.state !== state
    ) {
      return null;
    }
    sessionStorage.removeItem(PENDING_LINK_KEY);
    return {
      state: parsed.state,
      providerName:
        typeof parsed.providerName === "string"
          ? parsed.providerName.slice(0, 200)
          : "your identity provider",
    };
  } catch {
    return null;
  }
}

/** What a step-up was started for: the kind of action and ids, nothing secret. */
export type StepUpAction =
  | { kind: "link"; federationConfigId: string }
  | { kind: "unlink"; linkId: string }
  /** Linking at sign-in (LINK-AT-SIGN-IN): the offer is stored on its own. */
  | { kind: "offer" }
  /** A change of the account's second factors, made back on that page (TA-30). */
  | { kind: "factors" };

export interface PendingStepUp {
  state: string;
  /** The linked provider the person signs in at again. */
  proofLinkId: string;
  action: StepUpAction;
}

const PENDING_STEP_UP_KEY = "axiam.federationLink.stepUp";

const isId = (v: unknown): v is string =>
  typeof v === "string" && v.length > 0 && v.length <= MAX_STATE_LEN;

/** A step-up action from untrusted data (storage, router state), or `null`. */
export function parseStepUpAction(raw: unknown): StepUpAction | null {
  const a = (raw ?? {}) as Record<string, unknown>;
  if (a.kind === "link" && isId(a.federationConfigId)) {
    return { kind: "link", federationConfigId: a.federationConfigId };
  }
  if (a.kind === "offer" || a.kind === "factors") return { kind: a.kind };
  if (a.kind === "unlink" && isId(a.linkId)) {
    return { kind: "unlink", linkId: a.linkId };
  }
  return null;
}

/**
 * Store what to do after the provider returns. `false` when storage is
 * unavailable: the caller then must not leave, as nothing could resume.
 */
export function rememberPendingStepUp(pending: PendingStepUp): boolean {
  try {
    sessionStorage.setItem(PENDING_STEP_UP_KEY, JSON.stringify(pending));
    return true;
  } catch {
    return false;
  }
}

/**
 * The pending action, removed from storage before it is returned (so it cannot
 * run twice), if and only if `state` is the one it was stored for.
 */
export function takePendingStepUp(state: string | null): PendingStepUp | null {
  try {
    const raw = sessionStorage.getItem(PENDING_STEP_UP_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingStepUp>;
    const action = parseStepUpAction(parsed.action);
    if (!isId(parsed.state) || parsed.state !== state || !isId(parsed.proofLinkId) || !action) {
      return null;
    }
    sessionStorage.removeItem(PENDING_STEP_UP_KEY);
    return { state: parsed.state, proofLinkId: parsed.proofLinkId, action };
  } catch {
    return null;
  }
}

/** Drop an abandoned step-up (the person came back without finishing it). */
export function clearPendingStepUp(): void {
  try {
    sessionStorage.removeItem(PENDING_STEP_UP_KEY);
  } catch {
    // Nothing to clear.
  }
}

/** An administrator's invitation, carried from the mail link to the profile. */
export interface PendingInvitation {
  federationConfigId: string;
  token: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TOKEN_RE = /^[0-9a-f]{64}$/i;

/** Validate the two values an invitation link carries; `null` if either is malformed. */
export function parseInvitation(
  federationConfigId: string | null,
  token: string | null,
): PendingInvitation | null {
  if (!federationConfigId || !token) return null;
  if (!UUID_RE.test(federationConfigId) || !TOKEN_RE.test(token)) return null;
  return { federationConfigId, token };
}

export function rememberInvitation(invitation: PendingInvitation): void {
  try {
    sessionStorage.setItem(INVITATION_KEY, JSON.stringify(invitation));
  } catch {
    // Without storage the invitation cannot survive the sign-in; the person
    // can still link from their profile, which needs no invitation.
  }
}

/** The stored invitation, re-validated; it stays stored until it is used. */
export function peekInvitation(): PendingInvitation | null {
  try {
    const raw = sessionStorage.getItem(INVITATION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingInvitation>;
    return parseInvitation(
      typeof parsed.federationConfigId === "string" ? parsed.federationConfigId : null,
      typeof parsed.token === "string" ? parsed.token : null,
    );
  } catch {
    return null;
  }
}

export function clearInvitation(): void {
  try {
    sessionStorage.removeItem(INVITATION_KEY);
  } catch {
    // Nothing to clear.
  }
}
