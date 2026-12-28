/**
 * Wording that tells apart the rows of a role one subject holds on several
 * scopes. A row is identified by role (or subject) AND resource.
 */

/**
 * Appended to an unassign control's accessible name, only when the same pair
 * appears on more than one row and the name alone would be ambiguous.
 */
export function unassignLabelSuffix(
  rows: number,
  resourceId: string | null,
  nameFor: (id: string) => string,
): string {
  if (rows < 2) return "";
  return resourceId ? ` under ${nameFor(resourceId)}` : " (not resource-scoped)";
}

/** What an unassign confirmation says about the rows it leaves in place. */
export function otherAssignmentsNote(
  others: number,
  resourceId: string | null,
  roleIsGlobal: boolean,
  organizationScope: boolean,
): string {
  if (others < 1) return "";
  const wide = organizationScope ? "organization-wide" : "tenant-wide";
  const which = resourceId
    ? "Only this assignment is removed"
    : `Only the ${wide} assignment is removed`;
  const global = roleIsGlobal
    ? " The role is global, so it keeps applying to every resource while another assignment remains."
    : "";
  return ` ${which}; the other assignments of this role are left alone.${global}`;
}

/** Said when an unassign is answered `404`: somebody else removed it first. */
export const ASSIGNMENT_GONE =
  "This assignment no longer exists. The list has been refreshed.";
