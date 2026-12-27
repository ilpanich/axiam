/**
 * The one way the app renews its session, for the 401 interceptor and for the
 * boot alike.
 *
 * Refresh tokens are single-use and every tab shares the cookies, so two tabs
 * renewing at once spend the same token twice. Renewals therefore take turns
 * across the whole browser (Web Locks), and each turn first asks whether
 * somebody else already renewed.
 *
 * Takes the HTTP client as an argument so that `lib/api` can use it without a
 * cycle, and so that a test mocking `@/lib/api` mocks these requests too.
 */
import type { AxiosInstance, AxiosRequestConfig } from "axios";
import { forgetSessionTenant } from "@/lib/sessionHint";

const LOCK_NAME = "axiam.session-refresh";
const REQUEST_TIMEOUT_MS = 15_000;
/** Longer than a holder can take (two requests), so only a stuck one expires. */
const LOCK_WAIT_MS = 35_000;
/** How long a refused refresh waits for another tab's new cookies to land. */
const SETTLE_DELAYS_MS = [300, 1200];

/** Is the access cookie this browser holds now accepted? */
async function isSessionCurrent(client: AxiosInstance): Promise<boolean> {
  // `_retry` keeps the interceptor from answering this 401 with another
  // renewal, which would wait for the lock this one holds.
  const probe: AxiosRequestConfig & { _retry: boolean } = {
    _retry: true,
    timeout: REQUEST_TIMEOUT_MS,
  };
  try {
    await client.get("/api/v1/auth/me", probe);
    return true;
  } catch {
    return false;
  }
}

/**
 * Run `task` while no other tab renews. Without Web Locks, or when the lock is
 * not granted in time, run it anyway: the settle check below still applies.
 */
async function inTurn<T>(task: () => Promise<T>): Promise<T> {
  const locks = globalThis.navigator?.locks;
  if (!locks) return task();
  const giveUp = new AbortController();
  const timer = setTimeout(() => giveUp.abort(), LOCK_WAIT_MS);
  let granted = false;
  try {
    return await locks.request(LOCK_NAME, { signal: giveUp.signal }, () => {
      granted = true;
      return task();
    });
  } catch (error) {
    if (granted) throw error;
    return task();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Make the browser hold a current access cookie, by refreshing unless it
 * already does. Rejects with the refresh error when the session is refused.
 *
 * `tenantId` is the tenant the principal LIVES in: the session row is keyed by
 * it. `org_id` is not sent; the server derives it from the tenant.
 */
export async function renewSession(
  client: AxiosInstance,
  tenantId: string,
): Promise<void> {
  try {
    await inTurn(async () => {
      if (await isSessionCurrent(client)) return;
      await client.post(
        "/api/v1/auth/refresh",
        { tenant_id: tenantId },
        { timeout: REQUEST_TIMEOUT_MS },
      );
    });
  } catch (error) {
    const status = (error as { response?: { status?: number } }).response?.status;
    // 401: the token was spent. 403: the CSRF cookie changed under us. Either
    // may be another tab's renewal whose cookies are still on the way.
    if (status !== 401 && status !== 403) throw error;
    for (const delay of SETTLE_DELAYS_MS) {
      await new Promise((resolve) => setTimeout(resolve, delay));
      if (await isSessionCurrent(client)) return;
    }
    // Refused for good: the next boot need not try again.
    if (status === 401) forgetSessionTenant();
    throw error;
  }
}
