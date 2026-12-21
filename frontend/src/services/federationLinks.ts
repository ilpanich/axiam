import api from "@/lib/api";

/**
 * Linking a sign-in provider to an account that already exists (U-2b).
 *
 * Two audiences, two halves:
 *
 * - **The signed-in person** (`/api/v1/users/me/federation-links…`): list the
 *   providers linked to their own account, start a browser link (which needs
 *   their current password), complete it on the SSO callback route, and
 *   remove a link. The server binds the provider identity to the account whose
 *   session started the link and to nobody else.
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

export interface MyFederationLinks {
  links: LinkedProvider[];
  providers: LinkableProvider[];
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

export const federationLinksService = {
  listMine: (): Promise<MyFederationLinks> =>
    api
      .get<MyFederationLinks>("/api/v1/users/me/federation-links")
      .then((r) => ({
        links: r.data.links ?? [],
        providers: r.data.providers ?? [],
      })),

  start: (body: {
    federation_config_id: string;
    redirect_uri: string;
    current_password: string;
    invitation_token?: string;
  }): Promise<StartLinkResponse> =>
    api
      .post<StartLinkResponse>("/api/v1/users/me/federation-links/start", body)
      .then((r) => r.data),

  complete: (state: string, code: string): Promise<LinkResult> =>
    api
      .post<LinkResult>("/api/v1/users/me/federation-links/complete", {
        state,
        code,
      })
      .then((r) => r.data),

  /** Needs the current password, like a link (U-bundle review L3). */
  unlink: (linkId: string, currentPassword: string): Promise<void> =>
    api
      .delete(`/api/v1/users/me/federation-links/${linkId}`, {
        data: { current_password: currentPassword },
      })
      .then(() => undefined),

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
