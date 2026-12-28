import { useEffect, useRef } from "react";
import { useAuthStore } from "@/stores/auth";
import {
  fetchCurrentUser,
  withReachableTenantSelected,
} from "@/lib/fetchCurrentUser";
import api from "@/lib/api";
import { renewableSessionTenant } from "@/lib/sessionHint";
import { renewSession } from "@/lib/sessionRenewal";

/**
 * Auth initialization hook — calls GET /api/v1/auth/me on mount to
 * rehydrate auth state from cookies. If 200, populates store.
 *
 * If the first /auth/me returns null (access cookie expired) the hook
 * renews the session once through the api instance (which attaches
 * X-CSRF-Token) and re-fetches, so a valid refresh cookie keeps the user
 * logged in across a page reload or a new tab (CQ-F28). The tenant the refresh
 * names comes from `lib/sessionHint`; with none, nothing is sent. On any
 * failure it treats the user as unauthenticated.
 */
export function useAuthInit() {
  const setUser = useAuthStore((s) => s.setUser);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const setTenantContext = useAuthStore((s) => s.setTenantContext);
  // CQ-F35: useRef once-guard prevents a second HTTP request under React 18
  // StrictMode (which mounts effects twice in development). The cancelled flag
  // still handles concurrent response handling from a single invocation.
  const initialized = useRef(false);

  useEffect(() => {
    // CQ-F35: the useRef guard is the SINGLE de-dup mechanism for the boot
    // fetch. Refs persist across React 18 StrictMode's unmount/remount, so the
    // second mount returns here and no duplicate /auth/me fires.
    //
    // Do NOT add a `cancelled`-on-cleanup flag back: under StrictMode the first
    // init() would be cancelled by its own cleanup while this guard blocks any
    // replacement init(), so neither setUser nor clearAuth runs and
    // isInitializing stays true forever (permanent loading spinner — the
    // regression this comment guards against). init() must always run to
    // completion; setUser/clearAuth clears isInitializing exactly once. Writing
    // to the global store after a StrictMode unmount is harmless (it is not
    // component-local state).
    if (initialized.current) return;
    initialized.current = true;

    async function init() {
      let user = await fetchCurrentUser();

      // Access cookie expired but refresh cookie may still be valid:
      // renew once before declaring unauthenticated.
      const tenantId = user ? null : renewableSessionTenant();
      if (tenantId) {
        try {
          await renewSession(api, tenantId);
          user = await fetchCurrentUser();
        } catch {
          // Genuinely unauthenticated — fall through to clearAuth.
        }
      }

      if (user) {
        // A tenant-restricted organization principal is placed in a tenant it
        // can work in before the store is populated, so the UI never renders
        // the empty organization-scope permission set it would otherwise start
        // with. No-op for everyone else.
        const scoped = await withReachableTenantSelected(user);
        setUser(scoped);
        // CQ-F29: Restore tenantSlug/orgSlug from /auth/me response so the
        // tenant context survives a hard reload. Slugs come from the backend,
        // not fabricated client-side (ASVS V4 / T-11-05-CTX).
        if (scoped.tenantSlug && scoped.orgSlug) {
          setTenantContext(scoped.tenantSlug, scoped.orgSlug);
        }
      } else {
        clearAuth();
      }
    }

    init();
  }, [setUser, clearAuth, setTenantContext]);
}
