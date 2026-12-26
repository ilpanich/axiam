import axios, {
  type AxiosInstance,
  type InternalAxiosRequestConfig,
  type AxiosResponse,
  type AxiosError,
} from "axios";
import { useAuthStore } from "@/stores/auth";

import { ACTIVE_TENANT_HEADER, getActiveTenant } from "@/lib/activeTenant";
import { queryClient } from "@/lib/queryClient";

const api: AxiosInstance = axios.create({
  baseURL: "/",
  headers: {
    "Content-Type": "application/json",
  },
  withCredentials: true, // Send cookies on ALL requests
});

// Parse the axiam_csrf cookie from document.cookie string.
// Hardcoded regex avoids ReDoS (CWE-1333) from dynamic RegExp construction.
function getCookie(name: "axiam_csrf"): string | null {
  const AXIAM_CSRF_RE = /(?:^|;\s*)axiam_csrf=([^;]*)/;
  if (name !== "axiam_csrf") return null;
  const match = document.cookie.match(AXIAM_CSRF_RE);
  return match ? decodeURIComponent(match[1]) : null;
}

// State-changing HTTP methods that need CSRF token
const CSRF_METHODS = new Set(["post", "put", "patch", "delete"]);

// Request interceptor: inject X-CSRF-Token header on state-changing requests
// (per D-03, D-04), and the active tenant when one is selected.
api.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const method = (config.method || "get").toLowerCase();
    if (CSRF_METHODS.has(method) && config.headers) {
      const csrfToken = getCookie("axiam_csrf");
      if (csrfToken) {
        config.headers["X-CSRF-Token"] = csrfToken;
      }
    }
        // The tenant an organization-level principal is acting on, when it has
    // switched. Read here rather than held here — see `lib/activeTenant`.
    const activeTenant = getActiveTenant();
    // An explicit header wins: a panel showing a tenant other than the selected
    // one names it per call (see `actingTenantConfig`), and overwriting that
    // with the topbar selection would send the request to the wrong tenant.
    if (
      activeTenant &&
      config.headers &&
      !config.headers[ACTIVE_TENANT_HEADER]
    ) {
      config.headers[ACTIVE_TENANT_HEADER] = activeTenant;
    }
    return config;
  },
  (error: AxiosError) => Promise.reject(error)
);

// Track if a refresh is already in progress
let isRefreshing = false;
let failedQueue: Array<{
  resolve: (value: unknown) => void;
  reject: (error: unknown) => void;
}> = [];

function processQueue(error: unknown) {
  failedQueue.forEach((prom) => {
    if (error) {
      prom.reject(error);
    } else {
      prom.resolve(undefined);
    }
  });
  failedQueue = [];
}

// Endpoints that must never trigger a silent refresh (avoids infinite loops).
//
// The WebAuthn *authentication* ceremony belongs here for a different reason
// than the rest: it is a way of PROVING an identity, not a call made with one
// already proven. A 401 from it means "that assertion did not authenticate
// you", never "your access token aged out", so refreshing and replaying it is
// meaningless — and actively harmful on the login page, where the failure path
// below does a full `window.location` redirect that throws the user back to the
// first step of the form they were filling in.
const SKIP_REFRESH = [
  "/api/v1/auth/refresh",
  "/api/v1/auth/login",
  "/api/v1/auth/logout",
  // Public: a link offer's 401 means the offer is gone.
  "/api/v1/auth/federation/link-offer",
  "/api/v1/auth/webauthn/authenticate/start",
  "/api/v1/auth/webauthn/authenticate/finish",
];

/**
 * Completing a link offer answers 401 for three reasons, and only an aged-out
 * session may be refreshed and repeated: not an offer that is gone, and not a
 * request with a proof, which may be wrong or spent and is never sent twice.
 */
function isOfferRefusal(error: AxiosError): boolean {
  if (!error.config?.url?.includes("/federation-links/offer/complete")) return false;
  const reason = (error.response?.data as { reason_code?: unknown } | undefined)?.reason_code;
  return (
    reason === "link_offer_invalid" ||
    /"(current_password|step_up_token)":/.test(String(error.config.data))
  );
}

// Response interceptor: handle 401 with silent cookie-based refresh (per D-14)
api.interceptors.response.use(
  (response: AxiosResponse) => response,
  async (error: AxiosError) => {
    const originalRequest = error.config as
      | (InternalAxiosRequestConfig & { _retry?: boolean })
      | undefined;

    if (!originalRequest) {
      return Promise.reject(error);
    }

    // Skip refresh for login, logout, and the refresh endpoint itself
    const isSkipRefresh = SKIP_REFRESH.some((u) => originalRequest.url?.includes(u));
    const isAuthenticated = useAuthStore.getState().isAuthenticated;

    if (
      error.response?.status === 401 &&
      !originalRequest._retry &&
      !isSkipRefresh &&
      !isOfferRefusal(error) &&
      isAuthenticated
    ) {
      // CQ-F32: set _retry BEFORE the isRefreshing queue check and refresh call so
      // a 401 on the replayed request cannot trigger a second refresh cycle.
      originalRequest._retry = true;

      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          failedQueue.push({ resolve, reject });
        }).then(() => api(originalRequest));
      }

      isRefreshing = true;

      try {
        // Cookie-based refresh via the api instance so X-CSRF-Token is attached (CQ-F28).
        //
        // The refresh TOKEN comes from the httpOnly `axiam_refresh` cookie, but
        // `RefreshRequest` still needs `tenant_id` in the body: the server uses
        // it to resolve the owning organization, and posting `{}` here failed
        // every refresh with `missing field \`tenant_id\``, turning any routine
        // 401 into a forced logout. `org_id` is deliberately NOT sent — the
        // handler derives it from the tenant record and ignores whatever the
        // client claims (NEW-1).
        // The tenant the caller LIVES IN, not the one it is acting on.
        //
        // The server consumes the refresh token with
        // `consume_by_token_hash(tenant_id, hash)` — the session row is keyed
        // by tenant — and an organization-level administrator's session lives
        // in the organization's own tenant. `user.tenant_id` follows whichever
        // tenant the admin has selected, so once a tenant was selected this
        // posted the child tenant, no session was found there, and the refresh
        // failed. The replay below then 401'd too and the session was cleared:
        // working normally, then thrown back to the login page a quarter of an
        // hour in, which is exactly when the access token first ages out.
        //
        // `principal_tenant_id` is the field that says which tenant that is,
        // and `services/opaque.ts` already reads it the same way for the same
        // reason. It falls back to `tenant_id`, which is the same value for
        // every ordinary principal and for an organization-level one that has
        // not switched.
        const authUser = useAuthStore.getState().user;
        const tenantId = authUser?.principal_tenant_id ?? authUser?.tenant_id;
        if (!tenantId) {
          // No tenant means no session to rotate; refreshing would only 400.
          throw error;
        }
        await api.post("/api/v1/auth/refresh", { tenant_id: tenantId });
        // New cookies set by server response — no store update needed
        processQueue(null);
        return api(originalRequest);
      } catch (refreshError) {
        // A failed refresh is not by itself proof that the session is gone.
        //
        // Refresh tokens are single-use with rotation, and `isRefreshing` is
        // module state — it serializes refreshes within ONE tab and knows
        // nothing about the others. Two tabs open on the admin UI both hit a
        // 401 as the access token ages out, both POST `/auth/refresh`, and the
        // slower one presents a token the faster one already consumed. The
        // server correctly answers "already used"; the session is perfectly
        // alive, and the cookies in this very browser have already been rotated
        // by the other tab.
        //
        // Logging out here is what turned that race into the reported symptom:
        // working normally, then thrown back to the login page for no visible
        // reason — and in both tabs at once, because each reached this branch.
        //
        // So ask before concluding. Cookies are shared across tabs, so if
        // anyone rotated them the replayed request now carries a fresh access
        // cookie and simply succeeds. Only when the replay ALSO comes back
        // unauthenticated is the session genuinely gone.
        try {
          const replayed = await api(originalRequest);
          processQueue(null);
          return replayed;
        } catch (replayError) {
          const status = (replayError as AxiosError)?.response?.status;
          if (status !== 401) {
            // Something else went wrong with the replay (a 500, a network
            // drop). Report that, and leave the session alone — this is not
            // evidence about the credentials.
            processQueue(replayError);
            return Promise.reject(replayError);
          }
        }

        processQueue(refreshError);
        queryClient.clear();
        useAuthStore.getState().clearAuth();
        // Already on /login? Assigning `location.href` there reloads the page,
        // which re-runs whatever produced the 401 and reloads again. Let the
        // caller surface the error in place instead.
        if (window.location.pathname !== "/login") {
          window.location.href = "/login";
        }
        return Promise.reject(refreshError);
      } finally {
        isRefreshing = false;
      }
    }

    return Promise.reject(error);
  }
);

export default api;
