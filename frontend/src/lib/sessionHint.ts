/**
 * Which tenant this browser's session lives in, kept so that a reload or a new
 * tab can renew it: `POST /api/v1/auth/refresh` names the tenant, and at boot,
 * with the access cookie expired, `/auth/me` can no longer say it.
 *
 * A tenant UUID only — no token, nothing secret. `localStorage`, because a new
 * tab shares the cookies and needs the same answer. Unavailable storage (it
 * throws) costs the renewal, nothing else.
 */
const KEY = "axiam.sessionTenant";

export function rememberSessionTenant(tenantId: string): void {
  try {
    globalThis.localStorage?.setItem(KEY, tenantId);
  } catch {
    // See above.
  }
}

export function forgetSessionTenant(): void {
  try {
    globalThis.localStorage?.removeItem(KEY);
  } catch {
    // See above.
  }
}

/**
 * The tenant to renew with at boot, or `null` when there is nothing to renew:
 * none is known, or the CSRF cookie — which lives as long as the refresh token
 * and is removed at sign-out — is gone, so the server would refuse the request.
 */
export function renewableSessionTenant(): string | null {
  if (!/(?:^|;\s*)axiam_csrf=/.test(document.cookie)) return null;
  try {
    return globalThis.localStorage?.getItem(KEY) ?? null;
  } catch {
    return null;
  }
}
