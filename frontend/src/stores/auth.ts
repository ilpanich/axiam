import { create } from "zustand";

import { restoredActiveTenant, setActiveTenant } from "@/lib/activeTenant";
import { rememberSessionTenant } from "@/lib/sessionHint";

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  permissions: string[];
  /**
   * Raw tenant_id UUID from the backend (LoginUserInfo.tenant_id, 23-06).
   * Required by unauthenticated-but-tenant-scoped calls like
   * `resendVerification` (ResendVerificationRequest.tenant_id: Uuid).
   */
  tenant_id: string;
  /**
   * Display name of `tenant_id`, from /auth/me. Absent from an older server, or
   * when the lookup fails; show the slug then, never the id.
   */
  tenant_name?: string;
  /**
   * The tenant this principal **lives in**, where `tenant_id` is the one it is
   * currently **acting on**.
   *
   * Equal for every ordinary principal. They diverge only for an
   * organization-level one that has selected a child tenant, and the difference
   * decides where the caller's own credentials belong: a password change, and
   * the OPAQUE registration record that goes with it, are written to the tenant
   * the account lives in. Building a record against the selected tenant instead
   * is refused with "the OPAQUE session was issued for a different tenant".
   */
  principal_tenant_id?: string;
  /**
   * The caller's organization id, from `/auth/me`.
   *
   * Every organization-scoped route is addressed by id, and the only other way
   * to learn one was `GET /api/v1/organizations`, which is restricted to
   * `super-admin` — so any administrator below that role could not reach the
   * organization's CA certificates at all.
   */
  org_id?: string;
  /** Restored from /auth/me for slug-based tenant context (CQ-F29). */
  tenantSlug?: string;
  orgSlug?: string;
  /**
   * The caller's own tenant's effective OPAQUE policy, from /auth/me.
   *
   * Carried here because setting a password requires building a registration
   * record client-side, and the client needs to know whether to do that at all.
   * Absent means the tenant does not use OPAQUE (or settings could not be
   * resolved), in which case password-set requests simply omit the field.
   */
  opaque?: { opaque_mode: string; opaque_suite: string; opaque_ksf: string };
  /**
   * Whether this principal lives in the organization's own reserved tenant.
   *
   * An organization-level principal's global grants apply to every tenant in
   * the organization, so it can switch the tenant it acts on with a header on
   * the next request. An ordinary tenant principal cannot switch at all — it is
   * not a principal of any other tenant — and the selector has to say so rather
   * than offer a switch the server would refuse.
   */
  organization_level?: boolean;
  /**
   * The tenants this principal's roles reach, when they are restricted to
   * particular ones; absent when they are not.
   *
   * Absent is the ordinary case and means "wherever this principal's roles
   * reach" — every tenant of the organization for an organization-level
   * principal, its own tenant for anybody else. A present list is a
   * deliberately narrowed organization-level account: the tenant switcher and
   * the tenant list are filtered to it, and the organization's own controls are
   * not offered at all, because the server refuses that account every
   * organization-level action.
   *
   * Not a security boundary — `axiam_authz` drops the out-of-reach grants and
   * the `X-Axiam-Tenant` header is refused outright. This only lets the UI stop
   * offering what would be refused.
   */
  reachable_tenant_ids?: string[];
}

interface AuthState {
  user: AuthUser | null;
  tenantSlug: string | null;
  orgSlug: string | null;
  /**
   * The tenant an organization-level principal is currently acting on, or
   * `null` for its own (the organization scope).
   *
   * Mirrored into the API client, which sends it as `X-Axiam-Tenant`. Kept here
   * as well so the UI can show which tenant is selected without reaching into
   * the request layer.
   */
  activeTenantId: string | null;
  activeTenantName: string | null;
  isAuthenticated: boolean;
  isInitializing: boolean;
  /**
   * True while a tenant switch is in flight.
   *
   * A switch is not one atomic thing: the header changes immediately, but the
   * caller's *permissions* only change once `/auth/me` has been re-read for the
   * new scope. Rendering pages in between means gating them on the previous
   * tenant's permission set while their requests go to the new tenant — which
   * shows a Forbidden page for something the operator is allowed to do, or
   * offers a control the server will refuse. The layout holds a spinner while
   * this is true, which also unmounts the pages so they remount fresh
   * afterwards rather than re-rendering with a cache entry from before.
   */
  isSwitchingTenant: boolean;
}

interface AuthActions {
  setUser: (user: AuthUser) => void;
  clearAuth: () => void;
  setTenantContext: (tenantSlug: string, orgSlug: string) => void;
  setInitializing: (value: boolean) => void;
  /**
   * Act on `tenantId` from the next request onwards, or on the caller's own
   * tenant when `null`.
   *
   * Only meaningful for an organization-level principal; the server refuses the
   * header for anyone else, and refuses a tenant outside the caller's own
   * organization. Callers should clear cached query data after switching —
   * every list in the app is tenant-scoped, and showing one tenant's rows under
   * another tenant's name is worse than a blank page.
   */
  selectTenant: (tenantId: string | null, tenantName?: string | null) => void;
  /** Raise or lower {@link AuthState.isSwitchingTenant}. */
  setSwitchingTenant: (value: boolean) => void;
}

const initialState: AuthState = {
  user: null,
  tenantSlug: null,
  orgSlug: null,
  // Hydrated from this tab's storage rather than hard-null, so the topbar
  // label agrees with the tenant the HTTP client is actually acting on after a
  // reload. Both come from the same place — see `lib/activeTenant`.
  activeTenantId: restoredActiveTenant()?.id ?? null,
  activeTenantName: restoredActiveTenant()?.name ?? null,
  isAuthenticated: false,
  isInitializing: true,
  isSwitchingTenant: false,
};

export const useAuthStore = create<AuthState & AuthActions>()((set) => ({
  ...initialState,

  setUser: (user) => {
    // The tenant the caller lives in, not the one it acts on.
    rememberSessionTenant(user.principal_tenant_id ?? user.tenant_id);
    set({
      user,
      isAuthenticated: true,
      isInitializing: false,
    });
  },

  clearAuth: () => {
    // Clear the header too. A stale active tenant surviving a logout would be
    // sent on the *next* principal's requests, which is the sort of leftover
    // that only shows up when two people share a browser.
    setActiveTenant(null);
    set({ ...initialState, isInitializing: false });
  },

  setTenantContext: (tenantSlug, orgSlug) => set({ tenantSlug, orgSlug }),

  setInitializing: (value) => set({ isInitializing: value }),

  selectTenant: (tenantId, tenantName = null) => {
    setActiveTenant(tenantId, tenantName);
    set({ activeTenantId: tenantId, activeTenantName: tenantName });
  },

  setSwitchingTenant: (value) => set({ isSwitchingTenant: value }),
}));
