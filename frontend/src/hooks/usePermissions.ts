import { useAuthStore } from "@/stores/auth";

/**
 * RBAC permission gate hook — exposes a `can(permission)` predicate
 * backed by the authenticated user's effective permissions array.
 *
 * Contract (per UI-SPEC):
 * - `"*"` in the permissions array is a wildcard and satisfies every
 *   check **outside the reserved `network:` namespace**. The backend sets it
 *   for an organization-level super-admin, and that principal deliberately
 *   holds no `network:*` grant (#702: it would carry network administration
 *   into every tenant of the organization), so the server answers 403 to it
 *   on every network route. Letting the wildcard cover `network:` drew the
 *   Network access page for it and then filled the page with denials.
 *   A `network:` action counts only when it is listed explicitly.
 * - Unauthenticated or not-yet-hydrated state returns `false` for
 *   every check — consumers should combine with `isLoading` to avoid
 *   flashing disabled UI during boot.
 */

// CQ-F33: module-level stable empty array — avoids a new array reference on
// every render when the user has no permissions, preserving React.memo equality.
const EMPTY_PERMISSIONS: string[] = [];

/** The namespace the `"*"` wildcard never covers (`axiam_core::models::network`). */
const WILDCARD_EXCLUDED_PREFIX = "network:";

/** Whether the `"*"` wildcard stands for `permission`. */
export function wildcardCovers(permission: string): boolean {
  return !permission.trim().toLowerCase().startsWith(WILDCARD_EXCLUDED_PREFIX);
}

export function usePermissions() {
  const permissions = useAuthStore((s) => s.user?.permissions ?? EMPTY_PERMISSIONS);
  const isLoading = useAuthStore((s) => s.isInitializing);

  const can = (permission: string): boolean => {
    return (
      permissions.includes(permission) ||
      (permissions.includes("*") && wildcardCovers(permission))
    );
  };

  return { can, permissions, isLoading };
}
