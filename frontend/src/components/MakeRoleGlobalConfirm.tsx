import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useResourceNames } from "@/hooks/useResourceNames";
import { useIsOrganizationScope } from "@/lib/grantReach";
import type {
  AssignmentSubjectKind,
  GlobalWidening,
  ScopedAssignment,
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
function byKind(scoped: ScopedAssignment[]): string {
  const parts = (Object.keys(KINDS) as AssignmentSubjectKind[]).flatMap(
    (kind) => {
      const n = scoped.filter((a) => a.kind === kind).length;
      return n === 0 ? [] : [`${n} to ${KINDS[kind][n === 1 ? 0 : 1]}`];
    },
  );
  if (parts.length < 2) return "";
  return `: ${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** The effect on the scoped assignments that were counted. */
function counted(
  roleName: string,
  { scoped, unscoped }: GlobalWidening,
  organizationScope: boolean,
  nameFor: (id: string) => string,
): string {
  const count = scoped.length;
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
    const restricted = scoped.filter((a) => a.tenantRestricted).length;
    if (restricted > 0) {
      sentences.push(
        `Of these, ${restricted} ${restricted === 1 ? "is" : "are"} limited to particular tenants and gain${restricted === 1 ? "s" : ""} nothing.`,
      );
    }
    if (unscoped > 0) {
      sentences.push(
        unscoped === 1
          ? "The 1 assignment that names no resource would also start to apply in the tenants."
          : `The ${unscoped} assignments that name no resource would also start to apply in the tenants.`,
      );
    }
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
  sentences.push("A deny among its grants would then deny there too.");
  return sentences.join(" ");
}

/** What is said when the listings could not be read: the count is unknown. */
function uncounted(roleName: string, organizationScope: boolean): string {
  const reach = organizationScope
    ? "every resource of the organization scope; assignments that name no resource would also start to apply in the tenants"
    : "the whole tenant";
  return (
    `Could not check the assignments of "${roleName}", so the number of scoped assignments is unknown. ` +
    `Making the role global widens any scoped assignment to ${reach}. ` +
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
