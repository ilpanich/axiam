import { Page, test } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import {
  FIXTURE_STATE,
  MatrixFixture,
  TENANT_A_SLUG,
  TENANT_B_SLUG,
  storageStateFor,
} from "./matrix-fixture";

/**
 * The data the permission matrix is driven from: who the principals are, where
 * the frontend can go, and what each destination declares it requires.
 */

// ---------------------------------------------------------------------------
// Destinations
// ---------------------------------------------------------------------------

/**
 * One navigable area of the admin UI.
 *
 * `navPermission` is what `frontend/src/components/layout/navSections.tsx`
 * declares for the sidebar entry; `routePermission` is what
 * `frontend/src/router.tsx` wraps the route in. **They are recorded separately
 * on purpose.** Where they disagree the UI offers a live link into a page that
 * refuses — exactly the "renders a control the server would refuse" class — and
 * a single field would have hidden that by construction.
 *
 * `null` means "no gate declared at that layer".
 */
export interface NavDestination {
  path: string;
  label: string;
  navPermission: string | null;
  routePermission: string | null;
  /**
   * Whether the sidebar offers this destination at all. Defaults to `true`.
   *
   * A page reachable only from inside another page has no sidebar entry, so
   * there is no nav gate for the route gate to agree with — and recording it as
   * `navPermission: null` would claim there *is* one, declared ungated, which
   * is the exact shape of the `/audit-logs` finding. `false` says "not offered",
   * which is a different statement from "offered to everyone".
   *
   * The route gate is still asserted in both directions: a page nobody links to
   * is still reachable by typing its URL.
   */
  inNav?: boolean;
  /**
   * Whether the sidebar entry is gated on organization **standing** rather than
   * on a permission alone (`navSections.tsx`'s `organizationOnly`).
   *
   * No permission expresses this. `organizations:list` is seeded into every
   * tenant's own `super-admin` role, so a tenant administrator holds it and is
   * still refused every organization-level action by
   * `require_organization_principal`, which keys on where the caller's record
   * lives. Recorded here so the matrix asserts the gate the UI actually
   * applies: a model that knew only about permissions read the fix as a
   * regression and demanded the bug back.
   */
  organizationOnly?: boolean;
}

export const NAV_DESTINATIONS: NavDestination[] = [
  { path: "/dashboard", label: "Dashboard", navPermission: null, routePermission: null },
  { path: "/users", label: "Users", navPermission: "users:list", routePermission: "users:list" },
  // O-7: reports filed through an email-change notice's "this wasn't me" link,
  // and the unlock. Nav (`navSections.tsx`), route (`router.tsx`) and the REST
  // handler (`account_lock_reports::REVIEW_PERMISSION`) all gate on
  // `users:review_lock_reports`.
  {
    path: "/account-lock-reports",
    label: "Account-lock reports",
    navPermission: "users:review_lock_reports",
    routePermission: "users:review_lock_reports",
  },
  { path: "/groups", label: "Groups", navPermission: "groups:list", routePermission: "groups:list" },
  { path: "/roles", label: "Roles", navPermission: "roles:list", routePermission: "roles:list" },
  { path: "/permissions", label: "Permissions", navPermission: "permissions:list", routePermission: "permissions:list" },
  { path: "/resources", label: "Resources", navPermission: "resources:list", routePermission: "resources:list" },
  { path: "/scim-tokens", label: "SCIM Provisioning", navPermission: "scim_tokens:list", routePermission: "scim_tokens:list" },
  { path: "/service-accounts", label: "Service Accounts", navPermission: "service_accounts:list", routePermission: "service_accounts:list" },
  { path: "/federation", label: "Federation", navPermission: "federation:list", routePermission: "federation:list" },
  // G-3 (Phase 23): the tenant's LDAP / Active Directory identity source.
  { path: "/directory", label: "Directory", navPermission: "directory:read", routePermission: "directory:read" },
  // G-2 (Phase 23): the tenant's SAML 2.0 identity provider. Nav and route both
  // gate on `saml_sp:read`; the writes are gated inside the page.
  { path: "/saml", label: "SAML Service Providers", navPermission: "saml_sp:read", routePermission: "saml_sp:read" },
  { path: "/organizations", label: "Organizations", navPermission: "organizations:list", routePermission: "organizations:list", organizationOnly: true },
  { path: "/tenants", label: "Tenants", navPermission: "tenants:list", routePermission: "tenants:list" },
  { path: "/certificates", label: "Certificates", navPermission: "certificates:list", routePermission: "certificates:list" },
  { path: "/pgp-keys", label: "PGP Keys", navPermission: "pgp_keys:list", routePermission: "pgp_keys:list" },
  { path: "/webhooks", label: "Webhooks", navPermission: "webhooks:list", routePermission: "webhooks:list" },
  // G-6 (Phase 23): the downstream SCIM service providers this tenant's users
  // and groups are pushed to. Nav and route both gate on `scim_targets:read`;
  // the writes are gated inside the page.
  { path: "/scim-targets", label: "SCIM Targets", navPermission: "scim_targets:read", routePermission: "scim_targets:read" },
  // G-5 (Phase 23): the receivers of the tenant's SSF security events. Nav and
  // route both gate on `ssf_streams:read`; the writes are gated inside the page.
  { path: "/ssf", label: "SSF Streams", navPermission: "ssf_streams:read", routePermission: "ssf_streams:read" },
  { path: "/reactors", label: "Reactors", navPermission: "reactors:list", routePermission: "reactors:list" },
  // RADIUS Live profile (W6.8): network segments, reply profiles and the tenant's
  // Session-Timeout cap. `navSections.tsx` and `router.tsx` both gate on
  // `network:read`; the writes are gated inside the page. Acts on the caller's
  // own tenant, so it is not `organizationOnly`.
  { path: "/network", label: "Network access", navPermission: "network:read", routePermission: "network:read" },
  { path: "/oauth2-clients", label: "OAuth2 Clients", navPermission: "oauth2_clients:list", routePermission: "oauth2_clients:list" },
  // This one was the finding: the sidebar declared no permission while the route
  // required `audit_logs:list`, so the entry stayed enabled for a principal the
  // route would refuse. Both sides now declare it, and the pair is recorded here
  // so the "nav gate and route gate agree" assertion has something to compare.
  { path: "/audit-logs", label: "Audit Logs", navPermission: "audit_logs:list", routePermission: "audit_logs:list" },
  { path: "/notification-rules", label: "Notification Rules", navPermission: "notification_rules:list", routePermission: "notification_rules:list" },
  { path: "/device", label: "Connect a Device", navPermission: null, routePermission: null },
  // G-7 (Phase 23): the user's half of a CIBA request, reached from the link in
  // the notification mail, never from the sidebar, and gated by nothing but a
  // session — the same self-service class as `/device`. Opened without a
  // `request_id` it shows its "not found" state, never Access Denied.
  {
    path: "/ciba/approve",
    label: "Approve a sign-in",
    navPermission: null,
    routePermission: null,
    inNav: false,
  },
  { path: "/profile", label: "Profile", navPermission: null, routePermission: null },
  { path: "/privacy", label: "Privacy & Data", navPermission: null, routePermission: null },
  { path: "/settings", label: "Settings", navPermission: "settings:get", routePermission: "settings:get" },
  // Reached from the Settings page, not the sidebar — and gated by a permission
  // no other destination uses, so before this entry existed the whole
  // `webauthn_policy:read` boundary went unmeasured in both directions.
  // Self-service, reachable from the profile page rather than the sidebar, and
  // gated by nothing but a session — the same class as `/profile` itself. Listed
  // rather than exempted so the matrix actually opens them: a regression that
  // accidentally put a permission in front of "change your own password" would
  // otherwise be invisible here.
  {
    path: "/profile/change-password",
    label: "Change Password",
    navPermission: null,
    routePermission: null,
    inNav: false,
  },
  {
    path: "/profile/mfa",
    label: "Multi-factor Authentication",
    navPermission: null,
    routePermission: null,
    inNav: false,
  },
  // Reached only by redirect from `/oauth2/authorize`, never from the sidebar,
  // and gated by nothing but a session: consenting to release one's own
  // address or phone is the same self-service class as `/privacy`. Listed
  // rather than exempted for the reason the profile pages are — a regression
  // that put a permission in front of "consent to share your own details"
  // would make the consent hop unreachable for exactly the users it is for,
  // and that failure is invisible unless the matrix opens the page.
  //
  // Visited here with no query string, which is the "nothing to decide"
  // branch: the assertion is that the route renders for every principal, not
  // that a consent request can be reconstructed from a bare URL.
  {
    path: "/consent",
    label: "Share your details",
    navPermission: null,
    routePermission: null,
    inNav: false,
  },
  {
    path: "/settings/webauthn-attestation-policy",
    label: "WebAuthn Attestation Policy",
    navPermission: null,
    routePermission: "webauthn_policy:read",
    inNav: false,
  },
];

// ---------------------------------------------------------------------------
// Principals
// ---------------------------------------------------------------------------

export interface MatrixPrincipal {
  key: string;
  username: string;
  /** `null` = signs in at organization level, naming no tenant. */
  tenantSlug: string | null;
  storageState: string;
  /** One line on what this principal exists to prove. */
  purpose: string;
}

export const MATRIX_PRINCIPALS: MatrixPrincipal[] = [
  {
    key: "org-admin",
    username: "admin",
    tenantSlug: null,
    storageState: storageStateFor("org-admin"),
    purpose: "organization super-admin — must reach every tenant",
  },
  {
    key: "org-a-admin",
    username: "mx-org-a-admin",
    tenantSlug: null,
    purpose:
      "organization-level but restricted to tenant A — reaches A, not B, not the organization",
    storageState: storageStateFor("org-a-admin"),
  },
  {
    key: "tenant-admin",
    username: "tenant-admin",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("tenant-admin"),
    purpose: "super-admin within tenant A only",
  },
  {
    key: "viewer",
    username: "mx-viewer",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("viewer"),
    purpose: "read-only across tenant A — the 'cannot do' half of the matrix",
  },
  {
    key: "editor",
    username: "mx-editor",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("editor"),
    purpose: "write, but only beneath resource mx-b — inheritance and its limit",
  },
  {
    key: "denied",
    username: "mx-denied",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("denied"),
    purpose: "an allow deep in the tree masked by a deny on an ancestor",
  },
  {
    key: "grouped",
    username: "mx-grouped",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("grouped"),
    purpose: "holds nothing directly — everything arrives through a group",
  },
  {
    key: "nobody",
    username: "mx-nobody",
    tenantSlug: TENANT_A_SLUG,
    storageState: storageStateFor("nobody"),
    purpose: "no roles at all — the floor the default-deny engine must hold",
  },
  {
    key: "b-admin",
    username: "mx-b-admin",
    tenantSlug: TENANT_B_SLUG,
    storageState: storageStateFor("b-admin"),
    purpose: "super-admin in tenant B — must see nothing of tenant A",
  },
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * The fixture the setup project built, or an empty one with a single problem
 * recorded. Returning an empty fixture rather than throwing is deliberate: the
 * structural assertions in the matrix do not need it, and losing them too
 * because the fixture failed would cost the wave breadth it did not have to
 * lose.
 */
export function readFixture(): MatrixFixture {
  if (!existsSync(FIXTURE_STATE)) {
    return {
      orgId: "",
      tenantA: "",
      tenantB: "",
      resources: {},
      scopes: {},
      roles: {},
      groups: {},
      users: {},
      serviceAccounts: {},
      caCertificates: {},
      certificates: {},
      problems: [`${FIXTURE_STATE} does not exist — the matrix setup project did not run`],
    };
  }
  return JSON.parse(readFileSync(FIXTURE_STATE, "utf8")) as MatrixFixture;
}

/**
 * For a test whose fixture or session is missing. In CI that is a broken setup,
 * so the test fails; on a developer's machine it is skipped as unverified.
 */
export function blocked(reason: string): void {
  const message = `unverified — blocked: ${reason}`;
  if (process.env["CI"]) throw new Error(message);
  test.skip(true, message);
}

/**
 * `true` if the permission array satisfies `permission`.
 *
 * `"*"` is the wildcard the backend sets for super-admin role holders, and the
 * UI's own `usePermissions().can` honours it — so the matrix must too, or every
 * super-admin assertion would invert. Like `can`, it never lets the wildcard
 * stand for a `network:` action: an organization-level super-admin holds no
 * `network:*` grant (#702), so the page is disabled for it and the server
 * answers 403 — a `network:` action counts only when listed explicitly.
 */
export function holds(permissions: string[], permission: string): boolean {
  const wildcard =
    permissions.includes("*") && !permission.trim().toLowerCase().startsWith("network:");
  return wildcard || permissions.includes(permission);
}

/**
 * Puts the page on the app's own origin, if it is not there already.
 *
 * Every helper below reaches the API through `page.evaluate` + `fetch`, which
 * is what makes the session cookie and the app's own origin apply. A fresh
 * Playwright page starts on `about:blank`, where `document.cookie` throws
 * `SecurityError` and a relative `fetch` has no origin to be relative to — so a
 * spec that asks the engine a question before navigating anywhere fails for a
 * reason that has nothing to do with the answer.
 */
export async function ensureOnApp(page: Page): Promise<void> {
  if (new URL(page.url()).protocol === "about:") {
    await page.goto("/dashboard", { waitUntil: "networkidle" });
  }
}

/**
 * Whether the signed-in principal may perform organization-level actions:
 * organization-level AND not confined to particular tenants — what
 * `require_organization_principal` checks on the server and
 * `useCanActOnOrganization` mirrors in the UI.
 */
export async function canActOnOrganization(page: Page): Promise<boolean> {
  await page.goto("/dashboard", { waitUntil: "networkidle" });
  return page.evaluate(async () => {
    const res = await fetch("/api/v1/auth/me", { credentials: "include" });
    if (!res.ok) return false;
    const body = (await res.json()) as {
      user?: { organization_level?: boolean; reachable_tenant_ids?: unknown };
    };
    // The same two fields, in the same order, as `useCanActOnOrganization` in
    // `src/lib/grantReach.ts`: organization-level, and not narrowed to
    // particular tenants. Read from the endpoint rather than hard-coded per
    // principal so the oracle stays the server.
    if (body.user?.organization_level !== true) return false;
    return !Array.isArray(body.user.reachable_tenant_ids);
  });
}

/**
 * The signed-in principal's effective permissions, read from the server.
 *
 * Taken from `GET /api/v1/auth/me` inside the page's own origin so the session
 * cookie and any acting-tenant state the app has set both apply — the same
 * answer the UI gates on, rather than a second opinion computed differently.
 */
export async function effectivePermissions(page: Page): Promise<string[] | null> {
  await page.goto("/dashboard", { waitUntil: "networkidle" });
  return page.evaluate(async () => {
    const res = await fetch("/api/v1/auth/me", { credentials: "include" });
    if (!res.ok) return null;
    const body = (await res.json()) as { permissions?: string[] };
    return body.permissions ?? null;
  });
}

/**
 * Asks the authorization engine directly.
 *
 * The UI can only show what it was told; `POST /api/v1/authz/check` is the
 * engine's own answer, and it is the only way to assert deny-override and
 * resource inheritance at the depth the fixture builds — no page renders
 * "may mx-denied update mx-d?".
 */
export async function authzCheck(
  page: Page,
  body: Record<string, unknown>,
): Promise<{ status: number; allowed: boolean | null }> {
  await ensureOnApp(page);
  return page.evaluate(async (payload) => {
    const csrf = document.cookie
      .split("; ")
      .find((c) => c.startsWith("axiam_csrf="))
      ?.split("=")[1];
    const res = await fetch("/api/v1/authz/check", {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
        ...(csrf ? { "X-CSRF-Token": decodeURIComponent(csrf) } : {}),
      },
      body: JSON.stringify(payload),
    });
    let allowed: boolean | null = null;
    try {
      const json = (await res.json()) as { allowed?: boolean };
      allowed = typeof json.allowed === "boolean" ? json.allowed : null;
    } catch {
      allowed = null;
    }
    return { status: res.status, allowed };
  }, body);
}
