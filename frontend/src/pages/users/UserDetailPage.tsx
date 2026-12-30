import { useState } from "react";
import { Link, useParams } from "react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  userService,
  type MfaMethod,
  type UpdateUserPayload,
} from "@/services/users";
import { roleService, type UserRoleAssignment } from "@/services/roles";
import { resourceService } from "@/services/resources";
import { AssignmentScopeBadge } from "@/components/AssignmentScope";
import {
  ASSIGNMENT_GONE,
  otherAssignmentsNote,
  unassignLabelSuffix,
} from "@/lib/assignmentText";
import { useIsOrganizationScope } from "@/lib/grantReach";
import {
  federationService,
  federationLinkService,
  type FederationLink,
} from "@/services/federation";
import { federationLinksService } from "@/services/federationLinks";
import { usePermissions } from "@/hooks/usePermissions";
import { FormDialog } from "@/components/FormDialog";
import { AssignRoleDialog } from "@/components/AssignRoleDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DataTable, type Column } from "@/components/DataTable";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Loader2, Trash2, ShieldX, Unlink, Mail } from "lucide-react";
import { cn, formatDate } from "@/lib/utils";
import { getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { useToast } from "@/hooks/useToast";
import { useAuthStore } from "@/stores/auth";
import { SectionCard, ToggleField } from "@/components/shared";
import { invalidateEntity } from "@/lib/queryInvalidation";

// ─── Info row ─────────────────────────────────────────────────────────────────
// NOTE: kept as a local copy — this InfoRow differs from components/shared.tsx's
// InfoRow (sm:items-center vs sm:items-start, sm:w-40 vs sm:w-36, no pt-0.5 on the
// label). Migrating would visibly change label alignment/width on this page, which
// violates this plan's behavior-preservation constraint (D-03). Left as a
// documented deviation for a future plan to reconcile intentionally.

function InfoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-4 py-2 border-b border-white/5 last:border-0">
      <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground sm:w-40 shrink-0">
        {label}
      </span>
      <span className="text-sm text-foreground/90">{children}</span>
    </div>
  );
}

// ─── Edit user form ───────────────────────────────────────────────────────────

interface EditFormProps {
  email: string;
  displayName: string;
  isActive: boolean;
  onEmailChange: (v: string) => void;
  onDisplayNameChange: (v: string) => void;
  onIsActiveChange: (v: boolean) => void;
}

function EditUserForm({
  email,
  displayName,
  isActive,
  onEmailChange,
  onDisplayNameChange,
  onIsActiveChange,
}: EditFormProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="detail-edit-email">Email *</Label>
        <Input
          id="detail-edit-email"
          type="email"
          value={email}
          onChange={(e) => onEmailChange(e.target.value)}
          required
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="detail-edit-display-name">Display Name</Label>
        <Input
          id="detail-edit-display-name"
          value={displayName}
          onChange={(e) => onDisplayNameChange(e.target.value)}
          placeholder="Alice Smith"
        />
      </div>
      <ToggleField
        id="detail-edit-is-active"
        label="Active"
        checked={isActive}
        onChange={onIsActiveChange}
      />
    </>
  );
}

// ─── MFA method type badge ────────────────────────────────────────────────────

/** The server's `MfaMethodType`: `Totp`, `Passkey` or `SecurityKey`. */
const METHOD_TYPE_LABELS: Record<MfaMethod["method_type"], string> = {
  Totp: "TOTP",
  Passkey: "Passkey",
  SecurityKey: "Security key",
};

function MethodTypeBadge({ type }: { type: MfaMethod["method_type"] }) {
  const styles =
    type === "Totp"
      ? "bg-cyan-500/15 text-cyan-400 border-cyan-500/30"
      : "bg-purple-500/15 text-purple-400 border-purple-500/30";
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border uppercase",
        styles
      )}
    >
      {METHOD_TYPE_LABELS[type] ?? type}
    </span>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────────

export function UserDetailPage() {
  const { userId } = useParams<{ userId: string }>();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { can } = usePermissions();

  // ─── User query ───────────────────────────────────────────────────────────────
  const {
    data: user,
    isLoading: userLoading,
    error: userError,
  } = useQuery({
    queryKey: ["user", userId],
    queryFn: () => userService.get(userId!),
    enabled: !!userId,
  });

  // ─── MFA methods query ────────────────────────────────────────────────────────
  const { data: mfaMethods = [], isLoading: mfaLoading } = useQuery({
    queryKey: ["user-mfa", userId],
    queryFn: () => userService.listMfaMethods(userId!),
    enabled: !!userId,
  });

  // ─── Federation links ─────────────────────────────────────────────────────────
  const canListFederation = can("federation:list");
  const canUnlinkFederation = can("federation:delete");

  const { data: federationLinks = [], isLoading: federationLinksLoading } =
    useQuery({
      queryKey: ["user-federation-links", userId],
      queryFn: () => federationLinkService.listForUser(userId!),
      enabled: !!userId && canListFederation,
    });

  // Resolve `federation_config_id` to the provider's name. The link endpoint
  // returns the id only, and a bare UUID tells an operator nothing about which
  // IdP is on the other end.
  const { data: federationConfigs = [] } = useQuery({
    queryKey: ["federation-configs"],
    queryFn: federationService.getAll,
    enabled: canListFederation,
  });

  const [unlinkTarget, setUnlinkTarget] = useState<FederationLink | null>(null);

  const unlinkMutation = useMutation({
    mutationFn: (id: string) => federationLinkService.unlink(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["user-federation-links", userId],
      });
      setUnlinkTarget(null);
    },
  });

  // ─── U-2b: invite the user to link a provider ────────────────────────────────
  // The administrator chooses a provider; the user receives a single-use,
  // seven-day mail link and links it themselves after signing in. No provider
  // subject is ever entered here. `users:update`, as the endpoint enforces.
  const canInviteToLink = can("users:update");
  const invitableConfigs = federationConfigs.filter(
    (c) =>
      c.enabled &&
      (c.protocol === "OAuth2" ||
        (c.protocol === "OidcConnect" && c.provider_kind !== "apple")) &&
      !federationLinks.some((l) => l.federation_config_id === c.id),
  );
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteConfigId, setInviteConfigId] = useState("");
  const [inviteError, setInviteError] = useState("");
  const [inviteNotice, setInviteNotice] = useState<string | null>(null);

  const inviteMutation = useMutation({
    mutationFn: (configId: string) => federationLinksService.invite(userId!, configId),
    onSuccess: (invitation) => {
      setInviteOpen(false);
      setInviteNotice(
        invitation.mail_sent
          ? `Invitation sent. It expires ${formatDate(invitation.expires_at)}.`
          : "The invitation was created, but no mail could be sent: check the email configuration.",
      );
    },
    onError: (err: unknown) => {
      setInviteError(
        getApiErrorStatus(err) === 409
          ? "This user already has that provider linked."
          : getApiErrorMessage(err, "Could not send the invitation."),
      );
    },
  });

  // SB-08 wave-3 review (nit): on the administrator's OWN account the server
  // treats these actions as self-service, which needs the current password
  // (an email change, removing a method, resetting MFA). This page sends
  // none, so it says where to make those changes instead.
  const isSelf = useAuthStore((s) => s.user?.id) === userId;
  const selfServiceNote =
    "This is your own account. Changing its email or MFA methods needs your " +
    "current password: use your profile page (Profile, or Profile → Manage MFA).";

  // ─── Edit state ───────────────────────────────────────────────────────────────
  const [editOpen, setEditOpen] = useState(false);
  const [editEmail, setEditEmail] = useState("");
  const [editDisplayName, setEditDisplayName] = useState("");
  const [editIsActive, setEditIsActive] = useState(true);
  const [editError, setEditError] = useState("");

  const editMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: UpdateUserPayload }) =>
      userService.update(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["user", userId] });
      void queryClient.invalidateQueries({ queryKey: ["users"] });
      setEditOpen(false);
    },
    onError: (err: unknown) => {
      setEditError(
        err instanceof Error ? err.message : "Failed to update user."
      );
    },
  });

  function openEdit() {
    if (!user) return;
    setEditEmail(user.email);
    setEditDisplayName(user.display_name ?? "");
    setEditIsActive(user.status === "Active");
    setEditError("");
    setEditOpen(true);
  }

  function handleEditSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setEditError("");
    if (!editEmail.trim()) {
      setEditError("Email is required.");
      return;
    }
    editMutation.mutate({
      id: userId!,
      payload: {
        email: editEmail.trim(),
        display_name: editDisplayName.trim() || undefined,
        status: editIsActive ? "Active" : "Inactive",
      },
    });
  }

  // ─── Delete MFA method state ──────────────────────────────────────────────────
  const [deleteMethod, setDeleteMethod] = useState<MfaMethod | null>(null);

  const deleteMethodMutation = useMutation({
    mutationFn: (methodId: string) =>
      userService.deleteMfaMethod(userId!, methodId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["user-mfa", userId] });
      void queryClient.invalidateQueries({ queryKey: ["user", userId] });
      setDeleteMethod(null);
    },
  });

  // ─── Reset MFA state ──────────────────────────────────────────────────────────
  const [resetMfaOpen, setResetMfaOpen] = useState(false);

  // The refusal this can now carry is `403 mfa_enforced` (T-267), which an
  // administrator sees only when resetting their OWN account under an
  // enforcing tenant — the self-service branch. The server writes the sentence
  // that names who can act ("an administrator must reset it for you"), so the
  // dialog renders it verbatim rather than classifying it here.
  const resetMfaMutation = useMutation({
    mutationFn: () => userService.resetMfa(userId!),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["user-mfa", userId] });
      void queryClient.invalidateQueries({ queryKey: ["user", userId] });
      setResetMfaOpen(false);
    },
  });

  // ─── Role assignment state ────────────────────────────────────────────────────
  //
  // The dialog owns the role list, both scope pickers and the error; this page
  // only says who is being granted the role and what to refresh afterwards.
  const [assignRoleOpen, setAssignRoleOpen] = useState(false);

  // Direct and group-inherited assignments, one row each. A role held both ways
  // is two rows: they are removed in different places.
  const { data: userRoles = [], isLoading: userRolesLoading } = useQuery({
    queryKey: ["user-roles", userId],
    queryFn: () => roleService.listByUser(userId!),
    enabled: !!userId,
  });
  const { data: resources = [] } = useQuery({
    queryKey: ["resources"],
    queryFn: () => resourceService.list(),
  });
  const resourceName = (id: string) =>
    resources.find((r) => r.id === id)?.name ?? id;
  const organizationScope = useIsOrganizationScope();
  // A role can be held on several scopes: these are the rows this page can
  // remove, and what tells two rows of one role apart.
  const directRoles = userRoles.filter((a) => a.source !== "group");
  const directCount = (roleId: string) =>
    directRoles.filter((a) => a.role.id === roleId).length;

  const [unassignTarget, setUnassignTarget] =
    useState<UserRoleAssignment | null>(null);
  const unassignRoleMutation = useMutation({
    mutationFn: (a: UserRoleAssignment) =>
      roleService.unassignFromUser(a.role.id, userId!, a.resource_id),
    onSuccess: () => {
      invalidateEntity(queryClient, "role-users");
      setUnassignTarget(null);
    },
    // Any other refusal is shown in the dialog.
    onError: (err: unknown) => {
      if (getApiErrorStatus(err) !== 404) return;
      invalidateEntity(queryClient, "role-users");
      setUnassignTarget(null);
      toast({ description: ASSIGNMENT_GONE });
    },
  });

  const userRoleColumns: Column<UserRoleAssignment>[] = [
    {
      key: "role",
      header: "Role",
      render: (row) => (
        <span className="text-sm text-foreground/90">{row.role.name}</span>
      ),
    },
    {
      key: "scope",
      header: "Scope",
      render: (row) => (
        <AssignmentScopeBadge
          resourceId={row.resource_id}
          nameFor={resourceName}
          tenantScope={row.tenant_scope}
          inherit={row.inherit}
          roleIsGlobal={row.role.is_global}
        />
      ),
    },
    {
      key: "source",
      header: "Assigned",
      render: (row) =>
        row.source === "group" ? (
          row.group_id ? (
            <span className="text-sm text-muted-foreground">
              via group{" "}
              <Link
                to={`/groups/${row.group_id}`}
                className="text-primary"
              >
                {row.group_name ?? row.group_id}
              </Link>
            </span>
          ) : (
            // Without `groups:get` the server names no group (U-bundle
            // review L2): the role still comes through one.
            <span className="text-sm text-muted-foreground">via a group</span>
          )
        ) : (
          <span className="text-sm text-muted-foreground">Directly</span>
        ),
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-20",
      render: (row) =>
        row.source === "group" ? null : (
          <button
            aria-label={`Unassign ${row.role.name}${unassignLabelSuffix(
              directCount(row.role.id),
              row.resource_id,
              resourceName,
            )}`}
            onClick={() => {
              // A refusal for another row must not show on this one's question.
              unassignRoleMutation.reset();
              setUnassignTarget(row);
            }}
            className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
          >
            <Unlink size={14} />
          </button>
        ),
    },
  ];

  // ─── MFA table columns ────────────────────────────────────────────────────────
  const mfaColumns: Column<MfaMethod>[] = [
    {
      key: "method_type",
      header: "Type",
      render: (row) => <MethodTypeBadge type={row.method_type} />,
    },
    {
      key: "name",
      header: "Name",
      render: (row) => (
        <span className="text-sm text-foreground/90">{row.name}</span>
      ),
    },
    {
      key: "algorithm",
      header: "Algorithm",
      render: (row) => (
        <span className="text-xs font-mono text-muted-foreground">
          {row.algorithm ?? "—"}
        </span>
      ),
    },
    {
      key: "created_at",
      header: "Registered",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {formatDate(row.created_at)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-20",
      render: (row) => (
        <button
          aria-label={`Remove ${row.name}`}
          onClick={() => setDeleteMethod(row)}
          className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
        >
          <Trash2 size={14} />
        </button>
      ),
    },
  ];

  const federationLinkColumns: Column<FederationLink>[] = [
    {
      key: "provider",
      header: "Provider",
      render: (row) => {
        const config = federationConfigs.find(
          (c) => c.id === row.federation_config_id
        );
        return (
          <span className="text-sm text-foreground/90">
            {/* The config may have been deleted out from under the link, so
                fall back to the raw id rather than rendering an empty cell. */}
            {config?.provider ?? row.federation_config_id}
          </span>
        );
      },
    },
    {
      key: "external_subject",
      header: "External Subject",
      render: (row) => (
        <span
          className="font-mono text-xs text-foreground/70 max-w-[220px] truncate block"
          title={row.external_subject}
        >
          {row.external_subject}
        </span>
      ),
    },
    {
      key: "external_email",
      header: "External Email",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {row.external_email ?? "—"}
        </span>
      ),
    },
    {
      key: "created_at",
      header: "Linked",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {formatDate(row.created_at)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-20",
      render: (row) =>
        canUnlinkFederation ? (
          <button
            aria-label={`Unlink federated identity ${row.external_subject}`}
            onClick={() => setUnlinkTarget(row)}
            className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
          >
            <Unlink size={14} />
          </button>
        ) : null,
    },
  ];

  // ─── Loading / error states ───────────────────────────────────────────────────
  if (userLoading) {
    return (
      <div className="flex items-center justify-center py-20">
        <Loader2 size={28} className="animate-spin text-primary/60" />
      </div>
    );
  }

  if (userError || !user) {
    return (
      <div className="glass-card text-center py-12 text-muted-foreground">
        User not found or failed to load.
      </div>
    );
  }

  return (
    <div className="max-w-4xl">
      {/* ── Section 1: User Info ── */}
      <SectionCard
        title="User Info"
        action={
          <Button size="sm" variant="ghost" onClick={openEdit}>
            Edit
          </Button>
        }
      >
        <InfoRow label="Username">{user.username}</InfoRow>
        <InfoRow label="Email">{user.email}</InfoRow>
        <InfoRow label="Display Name">
          {user.display_name ?? <span className="opacity-40">—</span>}
        </InfoRow>
        <InfoRow label="Status">
          <StatusBadge status={user.status === "Active" ? "active" : "inactive"} />
        </InfoRow>
        <InfoRow label="Email Verified">
          {user.email_verified ? (
            <span className="text-cyan-400">Verified</span>
          ) : (
            <span className="text-muted-foreground">Not verified</span>
          )}
        </InfoRow>
        <InfoRow label="MFA">
          {user.mfa_enabled ? (
            <span className="text-purple-400">Enabled</span>
          ) : (
            <span className="text-muted-foreground">Disabled</span>
          )}
        </InfoRow>
        <InfoRow label="Created">{formatDate(user.created_at)}</InfoRow>
        <InfoRow label="Updated">{formatDate(user.updated_at)}</InfoRow>
      </SectionCard>

      {/* ── Section 2: MFA Methods ── */}
      <SectionCard
        title="MFA Methods"
        action={
          <Button
            size="sm"
            variant="ghost"
            className="text-destructive hover:text-destructive"
            onClick={() => setResetMfaOpen(true)}
            disabled={mfaMethods.length === 0}
          >
            <ShieldX size={14} className="mr-1" />
            Reset MFA
          </Button>
        }
      >
        <DataTable
          columns={mfaColumns}
          data={mfaMethods}
          getRowKey={(row) => row.method_id}
          isLoading={mfaLoading}
          emptyMessage="No MFA methods registered."
        />
      </SectionCard>

      {/* ── Section 3: Federated Identities ──
          Which external IdP accounts can sign in as this user. Gated on
          federation:list, the same permission the endpoint enforces, so an
          operator without it sees no perpetually-failing panel. */}
      {canListFederation && (
        <SectionCard
          title="Federated Identities"
          action={
            canInviteToLink && invitableConfigs.length > 0 ? (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setInviteConfigId(invitableConfigs[0]?.id ?? "");
                  setInviteError("");
                  setInviteNotice(null);
                  setInviteOpen(true);
                }}
              >
                <Mail size={14} className="mr-1" />
                Invite to link
              </Button>
            ) : undefined
          }
        >
          {inviteNotice && (
            <p role="status" className="mb-3 text-sm text-muted-foreground">
              {inviteNotice}
            </p>
          )}
          <DataTable
            columns={federationLinkColumns}
            data={federationLinks}
            isLoading={federationLinksLoading}
            emptyMessage="No external identity provider is linked to this user."
          />
        </SectionCard>
      )}

      {/* ── Section 4: Role Assignments ── */}
      <SectionCard
        title="Role Assignments"
        action={
          <Button size="sm" onClick={() => setAssignRoleOpen(true)}>
            Assign Role
          </Button>
        }
      >
        <p className="mb-3 text-sm text-muted-foreground">
          Use "Assign Role" above to grant this user a role, optionally confined
          to one resource or to particular tenants. Roles inherited through a
          group are listed too; change those on the group.
        </p>
        <DataTable
          columns={userRoleColumns}
          data={userRoles}
          getRowKey={(row) =>
            `${row.source ?? "direct"}:${row.group_id ?? ""}:${row.role.id}:${row.resource_id ?? "global"}`
          }
          isLoading={userRolesLoading}
          emptyMessage="No roles assigned to this user."
        />
      </SectionCard>

      {/* Edit dialog */}
      <FormDialog
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title="Invite to link a sign-in provider"
        onSubmit={(e) => {
          e.preventDefault();
          setInviteError("");
          if (inviteConfigId) inviteMutation.mutate(inviteConfigId);
        }}
        isLoading={inviteMutation.isPending}
        submitLabel="Send invitation"
        error={inviteError}
        errorId="user-detail-invite-error"
      >
        <p className="text-sm text-muted-foreground">
          {user.username} receives an email with a single-use link, valid for seven days.
          After signing in, they confirm with their password and sign in at the provider;
          the identity is linked to their account only.
        </p>
        <div className="space-y-2">
          <Label htmlFor="invite-provider">Provider</Label>
          <select
            id="invite-provider"
            className="w-full rounded-md border border-white/10 bg-background px-3 py-2 text-sm"
            value={inviteConfigId}
            onChange={(e) => setInviteConfigId(e.target.value)}
          >
            {invitableConfigs.map((c) => (
              <option key={c.id} value={c.id}>
                {c.provider}
              </option>
            ))}
          </select>
        </div>
      </FormDialog>

      <FormDialog
        open={editOpen}
        onClose={() => setEditOpen(false)}
        title="Edit User"
        onSubmit={handleEditSubmit}
        isLoading={editMutation.isPending}
        submitLabel="Save Changes"
        error={editError}
        errorId="user-detail-edit-error"
      >
        {isSelf && (
          <p role="note" className="text-sm text-muted-foreground">
            {selfServiceNote}{" "}
            <Link to="/profile" className="text-primary">
              Open your profile
            </Link>
          </p>
        )}
        <EditUserForm
          email={editEmail}
          displayName={editDisplayName}
          isActive={editIsActive}
          onEmailChange={setEditEmail}
          onDisplayNameChange={setEditDisplayName}
          onIsActiveChange={setEditIsActive}
        />
      </FormDialog>

      {/* Delete MFA method confirm */}
      <ConfirmDialog
        open={deleteMethod !== null}
        onClose={() => setDeleteMethod(null)}
        onConfirm={() =>
          deleteMethod && deleteMethodMutation.mutate(deleteMethod.method_id)
        }
        title="Remove MFA Method"
        description={
          isSelf
            ? selfServiceNote
            : `Are you sure you want to remove "${deleteMethod?.name}"?`
        }
        isLoading={deleteMethodMutation.isPending}
        error={
          deleteMethodMutation.isError
            ? getApiErrorMessage(deleteMethodMutation.error)
            : null
        }
      />

      {/* Unlink federated identity confirm */}
      <ConfirmDialog
        open={unlinkTarget !== null}
        onClose={() => setUnlinkTarget(null)}
        onConfirm={() =>
          unlinkTarget && unlinkMutation.mutate(unlinkTarget.id)
        }
        title="Unlink Federated Identity"
        description={`"${unlinkTarget?.external_subject}" will no longer be able to sign in as this user through that identity provider. A later federated login with the same subject will establish a fresh link.`}
        confirmLabel="Unlink"
        isLoading={unlinkMutation.isPending}
      />

      {/* Reset MFA confirm */}
      <ConfirmDialog
        open={resetMfaOpen}
        onClose={() => setResetMfaOpen(false)}
        onConfirm={() => resetMfaMutation.mutate()}
        title="Reset MFA"
        description={
          isSelf
            ? selfServiceNote
            : "This will remove ALL MFA methods and reset the MFA state for this user. They will need to re-enroll. Are you sure?"
        }
        isLoading={resetMfaMutation.isPending}
        error={
          resetMfaMutation.isError
            ? getApiErrorMessage(resetMfaMutation.error)
            : null
        }
      />

      {/* Unassign a direct role confirm */}
      <ConfirmDialog
        open={unassignTarget !== null}
        onClose={() => setUnassignTarget(null)}
        onConfirm={() =>
          unassignTarget && unassignRoleMutation.mutate(unassignTarget)
        }
        title="Unassign Role"
        description={
          unassignTarget
            ? `Remove "${unassignTarget.role.name}" from this user${
                unassignTarget.resource_id
                  ? ` under "${resourceName(unassignTarget.resource_id)}"`
                  : ""
              }?${otherAssignmentsNote(
                directCount(unassignTarget.role.id) - 1,
                unassignTarget.resource_id,
                unassignTarget.role.is_global,
                organizationScope,
              )} Roles they hold through a group are not affected.`
            : ""
        }
        confirmLabel="Unassign"
        isLoading={unassignRoleMutation.isPending}
        error={
          unassignRoleMutation.isError &&
          getApiErrorStatus(unassignRoleMutation.error) !== 404
            ? getApiErrorMessage(unassignRoleMutation.error)
            : null
        }
      />

      {/* Assign role dialog */}
      <AssignRoleDialog
        open={assignRoleOpen}
        onClose={() => setAssignRoleOpen(false)}
        subject="user"
        held={directRoles}
        errorId="user-assign-role-error"
        onAssign={(roleId, resourceId, tenantScope, inherit) =>
          roleService.assignToUser(roleId, userId!, resourceId, tenantScope, inherit)
        }
        onAssigned={() => invalidateEntity(queryClient, "role-users")}
      />
    </div>
  );
}
