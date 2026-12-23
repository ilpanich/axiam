import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useResourceNames } from "@/hooks/useResourceNames";
import { useIsOrganizationScope } from "@/lib/grantReach";
import type {
  AssignmentSubjectKind,
  GlobalWidening,
  ScopedAssignment,
  UnscopedAssignment,
} from "@/services/roles";
import type { PendingMakeGlobal } from "@/hooks/useMakeRoleGlobalGuard";

/** How many assignments the confirmation names before it counts the rest. */
const NAMED = 3;

const KINDS: Record<AssignmentSubjectKind, [string, string]> = {
  user: ["a user", "users"],
  group: ["a group", "groups"],
  "service account": ["a service account", "service accounts"],
};

/** "2 to users and 1 to a group", or nothing when only one kind is involved. */
function byKind(rows: { kind: AssignmentSubjectKind }[]): string {
  const parts = (Object.keys(KINDS) as AssignmentSubjectKind[]).flatMap(
    (kind) => {
      const n = rows.filter((a) => a.kind === kind).length;
      return n === 0 ? [] : [`${n} to ${KINDS[kind][n === 1 ? 0 : 1]}`];
    },
  );
  if (parts.length < 2) return "";
  return `: ${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** The effect on the scoped assignments that were counted. */
function scopedEffect(
  roleName: string,
  scoped: ScopedAssignment[],
  organizationScope: boolean,
  nameFor: (id: string) => string,
): string[] {
  const count = scoped.length;
  if (count === 0) return [];
  const one = count === 1;
  const reach = organizationScope
    ? "every resource of the organization scope"
    : "the whole tenant";
  const sentences = [
    `Making "${roleName}" global widens ${count} scoped assignment${one ? "" : "s"} to ${reach}${byKind(scoped)}.`,
  ];
  if (organizationScope) {
    sentences.push(
      "An assignment that names a resource is not carried into the tenants.",
    );
  }

  const stopped = scoped.filter((a) => !a.inherit);
  if (stopped.length > 0) {
    const single = stopped.length === 1;
    const named = stopped
      .slice(0, NAMED)
      .map((a) => `${a.kind} "${a.name}" at "${nameFor(a.resource_id)}"`)
      .join(", ");
    const rest = stopped.length - NAMED;
    const everywhere = organizationScope
      ? "at every resource of the organization scope"
      : "everywhere — at every resource";
    sentences.push(
      `"${roleName}" has ${stopped.length} assignment${single ? "" : "s"} made to stop at ${single ? "its" : "their"} resource ` +
        `(inherit: false): ${named}${rest > 0 ? ` and ${rest} more` : ""}. ` +
        `Making the role global applies ${single ? "it" : "each of them"} ${everywhere}, including the ` +
        `descendants ${single ? "it was" : "they were"} made to stop short of — because a global role ignores where it ` +
        `is assigned.`,
    );
  } else {
    sentences.push(
      `${one ? "It then applies" : "Each then applies"} to every resource, not only the one it names, because a global role ignores where it is assigned.`,
    );
  }
  return sentences;
}

/**
 * At organization scope, the assignments naming no resource: a global role
 * carries them into the tenants, or into those a tenant limit selects.
 */
function carriedEffect(
  roleName: string,
  unscoped: UnscopedAssignment[],
  alsoScoped: boolean,
): string[] {
  const count = unscoped.length;
  if (count === 0) return [];
  const one = count === 1;
  const lead = `${alsoScoped ? "It also" : `Making "${roleName}" global`} carries ${count} assignment${one ? " that names" : "s that name"} no resource`;
  const limited = unscoped.filter((a) => a.tenantRestricted).length;
  const all = count - limited;
  if (limited === 0) {
    return [`${lead} into every tenant of the organization${byKind(unscoped)}.`];
  }
  if (all === 0) {
    return [
      `${lead} into the tenants ${one ? "it selects" : "they select"}${byKind(unscoped)}.`,
    ];
  }
  return [
    `${lead} into the tenants${byKind(unscoped)}.`,
    `Of those, ${all} ${all === 1 ? "reaches" : "reach"} every tenant of the organization and ${limited} only the tenants selected for ${limited === 1 ? "it" : "them"}.`,
  ];
}

/** Every effect that was counted, as one paragraph. */
function counted(
  roleName: string,
  { scoped, unscoped }: GlobalWidening,
  organizationScope: boolean,
  nameFor: (id: string) => string,
): string {
  return [
    ...scopedEffect(roleName, scoped, organizationScope, nameFor),
    ...(organizationScope
      ? carriedEffect(roleName, unscoped, scoped.length > 0)
      : []),
    "A deny among its grants would then deny there too.",
  ].join(" ");
}

/** What is said when the listings could not be read: the count is unknown. */
function uncounted(roleName: string, organizationScope: boolean): string {
  const widens = organizationScope
    ? "Making the role global widens any scoped assignment not limited to particular tenants to every resource of the organization scope, and carries assignments that name no resource into the tenants. "
    : "Making the role global widens any scoped assignment to the whole tenant. ";
  return (
    `Could not check the assignments of "${roleName}", so the number of scoped assignments is unknown. ` +
    widens +
    `That includes one made to stop at its resource (inherit: false), because a global role ignores where it ` +
    `is assigned. A deny among its grants would then deny there too.`
  );
}

/**
 * The confirmation `useMakeRoleGlobalGuard` asks for. Mounted only while a
 * question is pending, so the resource names it resolves cost no request on a
 * page that never asks.
 */
export function MakeRoleGlobalConfirm({
  pending,
  onConfirm,
  onCancel,
}: {
  pending: PendingMakeGlobal | null;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (pending === null) return null;
  return <Question pending={pending} onConfirm={onConfirm} onCancel={onCancel} />;
}

function Question({
  pending,
  onConfirm,
  onCancel,
}: {
  pending: PendingMakeGlobal;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { nameFor } = useResourceNames();
  const organizationScope = useIsOrganizationScope();
  const { roleName, widening } = pending;
  const effect =
    widening === null
      ? uncounted(roleName, organizationScope)
      : counted(roleName, widening, organizationScope, nameFor);

  return (
    <ConfirmDialog
      open
      onClose={onCancel}
      onConfirm={onConfirm}
      title="Make this role global?"
      description={`${effect} Make it global anyway?`}
      confirmLabel="Make global"
      cancelLabel="Keep it scoped"
    />
  );
}
