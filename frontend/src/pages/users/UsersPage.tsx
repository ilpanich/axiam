import { useState } from "react";
import { useNavigate } from "react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  userService,
  type User,
  type CreateUserPayload,
  type UpdateUserPayload,
} from "@/services/users";
import { PageHeader } from "@/components/PageHeader";
import { DataTable, type Column } from "@/components/DataTable";
import { FormDialog } from "@/components/FormDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { UserSessionsDialog } from "@/components/UserSessionsDialog";
import { StatusBadge } from "@/components/StatusBadge";
import { SearchInput } from "@/components/SearchInput";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PasswordPolicyChecker, checkPasswordPolicy } from "@/components/PasswordPolicyChecker";
import { Eye, Lock, LockOpen, MonitorSmartphone, Pencil, Plus, Trash2 } from "lucide-react";
import { cn, formatDate } from "@/lib/utils";
import { useToast } from "@/hooks/useToast";
import { getApiErrorMessage } from "@/lib/apiError";
import { ToggleField } from "@/components/shared";
import {
  OpaqueUnsupportedError,
  buildEnrollmentForTenant,
} from "@/services/opaque";
import { useAuthStore } from "@/stores/auth";
import { invalidateEntity } from "@/lib/queryInvalidation";

// ─── Locked Badge ─────────────────────────────────────────────────────────────

function LockedBadge({ locked }: { locked: boolean }) {
  if (!locked) return null;
  return (
    <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-amber-500/15 text-amber-400 border border-amber-500/30">
      Locked
    </span>
  );
}

// ─── MFA Badge ────────────────────────────────────────────────────────────────

function MfaBadge({ enabled }: { enabled: boolean }) {
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border",
        enabled
          ? "bg-purple-500/15 text-purple-400 border-purple-500/30"
          : "bg-muted/40 text-muted-foreground border-border"
      )}
    >
      {enabled ? "Enabled" : "Disabled"}
    </span>
  );
}

// ─── Create form fields ───────────────────────────────────────────────────────

interface CreateUserFieldsProps {
  username: string;
  email: string;
  password: string;
  displayName: string;
  onUsernameChange: (v: string) => void;
  onEmailChange: (v: string) => void;
  onPasswordChange: (v: string) => void;
  onDisplayNameChange: (v: string) => void;
}

function CreateUserFields({
  username,
  email,
  password,
  displayName,
  onUsernameChange,
  onEmailChange,
  onPasswordChange,
  onDisplayNameChange,
}: CreateUserFieldsProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="user-username">Username *</Label>
        <Input
          id="user-username"
          value={username}
          onChange={(e) => onUsernameChange(e.target.value)}
          placeholder="alice"
          required
          autoComplete="off"
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="user-email">Email *</Label>
        <Input
          id="user-email"
          type="email"
          value={email}
          onChange={(e) => onEmailChange(e.target.value)}
          placeholder="alice@example.com"
          required
          autoComplete="off"
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="user-password">Password *</Label>
        <Input
          id="user-password"
          type="password"
          value={password}
          onChange={(e) => onPasswordChange(e.target.value)}
          placeholder="••••••••"
          required
          autoComplete="new-password"
        />
        {password.length > 0 && (
          <div className="mt-2">
            <PasswordPolicyChecker password={password} />
          </div>
        )}
      </div>
      <div className="space-y-2">
        <Label htmlFor="user-display-name">Display Name</Label>
        <Input
          id="user-display-name"
          value={displayName}
          onChange={(e) => onDisplayNameChange(e.target.value)}
          placeholder="Alice Smith"
          autoComplete="off"
        />
      </div>
    </>
  );
}

// ─── Edit form fields ─────────────────────────────────────────────────────────

interface EditUserFieldsProps {
  email: string;
  displayName: string;
  isActive: boolean;
  onEmailChange: (v: string) => void;
  onDisplayNameChange: (v: string) => void;
  onIsActiveChange: (v: boolean) => void;
}

function EditUserFields({
  email,
  displayName,
  isActive,
  onEmailChange,
  onDisplayNameChange,
  onIsActiveChange,
}: EditUserFieldsProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="edit-user-email">Email *</Label>
        <Input
          id="edit-user-email"
          type="email"
          value={email}
          onChange={(e) => onEmailChange(e.target.value)}
          placeholder="alice@example.com"
          required
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="edit-user-display-name">Display Name</Label>
        <Input
          id="edit-user-display-name"
          value={displayName}
          onChange={(e) => onDisplayNameChange(e.target.value)}
          placeholder="Alice Smith"
        />
      </div>
      <ToggleField
        id="edit-user-is-active"
        label="Active"
        checked={isActive}
        onChange={onIsActiveChange}
      />
    </>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────────

export function UsersPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  // Carries the tenant's OPAQUE policy and the org/tenant slugs the enrolment
  // exchange needs; `/auth/me` puts them there.
  const user = useAuthStore((s) => s.user);
  // The tenant this page is acting on: an organization-level principal's
  // selection, or its own tenant when it has not switched. `POST /api/v1/users`
  // is scoped to exactly this tenant by the `X-Axiam-Tenant` header the API
  // client attaches, so the new account is created here.
  const activeTenantId = useAuthStore((s) => s.activeTenantId);

  // ─── Pagination + search + filter state ─────────────────────────────────────
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [lockedOnly, setLockedOnly] = useState(false);

  const { data, isLoading } = useQuery({
    queryKey: ["users", page, search],
    queryFn: () => userService.list(page, 20, search),
    placeholderData: (prev) => prev,
  });

  const users = data?.items ?? [];
  const total = data?.total ?? 0;
  const perPage = data?.limit ?? 20;
  const totalPages = Math.max(1, Math.ceil(total / perPage));

  const lockedCount = users.filter((u) => u.is_locked).length;
  const filteredUsers = lockedOnly ? users.filter((u) => u.is_locked) : users;

  function handleSearchChange(value: string) {
    setSearch(value);
    setPage(1);
  }

  // ─── Create state ─────────────────────────────────────────────────────────────
  const [createOpen, setCreateOpen] = useState(false);
  const [createUsername, setCreateUsername] = useState("");
  const [createEmail, setCreateEmail] = useState("");
  const [createPassword, setCreatePassword] = useState("");
  const [createDisplayName, setCreateDisplayName] = useState("");
  const [createError, setCreateError] = useState("");

  const createMutation = useMutation({
    mutationFn: (payload: CreateUserPayload) => userService.create(payload),
    onSuccess: () => {
      invalidateEntity(queryClient, "users");
      setCreateOpen(false);
      resetCreateForm();
    },
    onError: (err: unknown) => {
      const msg = getApiErrorMessage(err);
      setCreateError(msg);
      toast({ description: msg, variant: "destructive" });
    },
  });

  function resetCreateForm() {
    setCreateUsername("");
    setCreateEmail("");
    setCreatePassword("");
    setCreateDisplayName("");
    setCreateError("");
  }

  async function handleCreateSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setCreateError("");
    if (!createUsername.trim() || !createEmail.trim() || !createPassword) {
      setCreateError("Username, email, and password are required.");
      return;
    }
    if (!checkPasswordPolicy(createPassword)) {
      setCreateError("Password does not meet the requirements.");
      return;
    }

    // Build the new account's OPAQUE record here, in the browser that holds the
    // password. The server cannot: the envelope is sealed under a key derived
    // from the password by way of the OPRF, which is the whole point.
    //
    // Sealed against the tenant the account is being created IN, which is not
    // necessarily the caller's own. This used to build it from the signed-in
    // administrator's identity, so an organization administrator creating a user
    // inside a child tenant produced a session minted for the organization scope
    // and redeemed against the child — and the server refused it, correctly,
    // with "the OPAQUE session was issued for a different tenant". Creating a
    // user in any tenant but your own was impossible while OPAQUE was on.
    //
    // Returns null when this tenant has OPAQUE off or this browser cannot do it,
    // and the field is then simply absent — exactly what the server accepts
    // under `disabled` and `optional`. Anything else throws, and is reported:
    // silently omitting the record would create an account that cannot
    // authenticate under `required`, or one that never enrols under `optional`.
    const targetTenantId = activeTenantId ?? user?.tenant_id;
    if (!targetTenantId) {
      setCreateError("No tenant is selected. Reload the page and try again.");
      return;
    }

    let opaque;
    try {
      opaque = await buildEnrollmentForTenant({
        tenantId: targetTenantId,
        password: createPassword,
      });
    } catch (err) {
      const msg =
        err instanceof OpaqueUnsupportedError
          ? err.message
          : getApiErrorMessage(
              err,
              "Could not prepare secure login for this account. Please try again."
            );
      setCreateError(msg);
      toast({ description: msg, variant: "destructive" });
      return;
    }

    createMutation.mutate({
      username: createUsername.trim(),
      email: createEmail.trim(),
      password: createPassword,
      display_name: createDisplayName.trim() || undefined,
      ...(opaque ? { opaque } : {}),
    });
  }

  // ─── Edit state ───────────────────────────────────────────────────────────────
  const [editUser, setEditUser] = useState<User | null>(null);
  const [editEmail, setEditEmail] = useState("");
  const [editDisplayName, setEditDisplayName] = useState("");
  const [editIsActive, setEditIsActive] = useState(true);
  const [editError, setEditError] = useState("");

  const editMutation = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: UpdateUserPayload }) =>
      userService.update(id, payload),
    onSuccess: () => {
      invalidateEntity(queryClient, "users");
      setEditUser(null);
    },
    onError: (err: unknown) => {
      const msg = getApiErrorMessage(err);
      setEditError(msg);
      toast({ description: msg, variant: "destructive" });
    },
  });

  function openEdit(user: User) {
    setEditUser(user);
    setEditEmail(user.email);
    setEditDisplayName(user.display_name ?? "");
    setEditIsActive(user.status === "Active");
    setEditError("");
  }

  function handleEditSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setEditError("");
    if (!editUser || !editEmail.trim()) {
      setEditError("Email is required.");
      return;
    }
    editMutation.mutate({
      id: editUser.id,
      payload: {
        email: editEmail.trim(),
        display_name: editDisplayName.trim() || undefined,
        status: editIsActive ? "Active" : "Inactive",
      },
    });
  }

  // ─── Delete state ─────────────────────────────────────────────────────────────
  const [deleteUser, setDeleteUser] = useState<User | null>(null);

  const deleteMutation = useMutation({
    mutationFn: (id: string) => userService.remove(id),
    onSuccess: () => {
      invalidateEntity(queryClient, "users");
      setDeleteUser(null);
    },
    onError: (err: unknown) => {
      toast({ description: getApiErrorMessage(err), variant: "destructive" });
    },
  });

  // ─── Unlock state ─────────────────────────────────────────────────────────────
  const [userToUnlock, setUserToUnlock] = useState<User | null>(null);
  /** T-254 — whose sessions the read-only dialog is showing, if any. */
  const [sessionsFor, setSessionsFor] = useState<User | null>(null);

  const unlockMutation = useMutation({
    mutationFn: (userId: string) => userService.unlock(userId),
    onSuccess: () => {
      invalidateEntity(queryClient, "users");
      setUserToUnlock(null);
    },
    onError: (err: unknown) => {
      toast({ description: getApiErrorMessage(err), variant: "destructive" });
    },
  });

  // ─── Table columns ─────────────────────────────────────────────────────────────
  const columns: Column<User>[] = [
    {
      key: "display_name",
      header: "Display Name",
      render: (row) => (
        <span className="font-medium text-foreground/90">
          {row.display_name ?? row.username}
        </span>
      ),
    },
    {
      key: "username",
      header: "Username",
      render: (row) => (
        <code className="text-xs bg-white/5 px-1.5 py-0.5 rounded text-muted-foreground">
          {row.username}
        </code>
      ),
    },
    {
      key: "email",
      header: "Email",
      render: (row) => (
        <span className="text-muted-foreground text-sm">{row.email}</span>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (row) => (
        <div className="flex items-center gap-1.5">
          <StatusBadge status={row.status === "Active" ? "active" : "inactive"} />
          <LockedBadge locked={row.is_locked} />
        </div>
      ),
    },
    {
      key: "mfa_enabled",
      header: "MFA",
      render: (row) => <MfaBadge enabled={row.mfa_enabled} />,
    },
    {
      key: "email_verified",
      header: "Verified",
      render: (row) =>
        row.email_verified ? (
          <span className="text-cyan-400 text-sm" aria-label="Email verified">
            ✓
          </span>
        ) : (
          <span
            className="text-muted-foreground text-sm"
            aria-label="Email not verified"
          >
            —
          </span>
        ),
    },
    {
      key: "created_at",
      header: "Created",
      render: (row) => (
        <span className="text-muted-foreground text-sm">
          {formatDate(row.created_at)}
        </span>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-44",
      render: (row) => (
        <div className="flex items-center gap-1">
          {row.is_locked && (
            <button
              aria-label={`Unlock ${row.username}`}
              onClick={() => setUserToUnlock(row)}
              className="p-1.5 rounded hover:bg-cyan-500/10 text-muted-foreground hover:text-cyan-400 transition-colors"
            >
              <LockOpen size={14} />
            </button>
          )}
          <button
            aria-label={`Edit ${row.username}`}
            onClick={() => openEdit(row)}
            className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
          >
            <Pencil size={14} />
          </button>
          <button
            aria-label={`Sessions for ${row.username}`}
            title="Sessions, and any refresh-token replay they saw (T-254)"
            onClick={() => setSessionsFor(row)}
            className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
          >
            <MonitorSmartphone size={14} />
          </button>
          <button
            aria-label={`View ${row.username}`}
            onClick={() => navigate(`/users/${row.id}`)}
            className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
          >
            <Eye size={14} />
          </button>
          <button
            aria-label={`Delete ${row.username}`}
            onClick={() => setDeleteUser(row)}
            className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
          >
            <Trash2 size={14} />
          </button>
        </div>
      ),
    },
  ];

  return (
    <div>
      <PageHeader
        title="Users"
        description="Manage user accounts, credentials, and MFA settings."
        action={
          <Button
            onClick={() => {
              resetCreateForm();
              setCreateOpen(true);
            }}
          >
            <Plus size={16} />
            New User
          </Button>
        }
      />

      {/* Search + filter */}
      <div className="mb-4 flex items-center gap-3">
        <SearchInput
          value={search}
          onChange={handleSearchChange}
          placeholder="Search users…"
          className="max-w-sm"
        />
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            setLockedOnly(!lockedOnly);
            setPage(1);
          }}
          className={
            lockedOnly
              ? "bg-amber-500/15 text-amber-400 border border-amber-500/30"
              : "text-muted-foreground"
          }
        >
          <Lock className="mr-1 h-3.5 w-3.5" />
          {lockedOnly ? `Locked (${lockedCount})` : "Locked"}
        </Button>
      </div>

      <DataTable
        columns={columns}
        data={filteredUsers}
        isLoading={isLoading}
        emptyMessage={lockedOnly ? "No locked accounts." : "No users found."}
      />

      {/* Pagination */}
      <div className="flex items-center justify-between mt-4 text-sm text-muted-foreground">
        <span>
          Page {page} of {totalPages}
        </span>
        <div className="flex gap-2">
          <Button
            variant="ghost"
            size="sm"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            Previous
          </Button>
          <Button
            variant="ghost"
            size="sm"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          >
            Next
          </Button>
        </div>
      </div>

      {/* Create dialog */}
      <FormDialog
        open={createOpen}
        onClose={() => {
          setCreateOpen(false);
          resetCreateForm();
        }}
        title="New User"
        onSubmit={handleCreateSubmit}
        isLoading={createMutation.isPending}
        submitLabel="Create"
        error={createError}
        errorId="user-create-error"
      >
        <CreateUserFields
          username={createUsername}
          email={createEmail}
          password={createPassword}
          displayName={createDisplayName}
          onUsernameChange={setCreateUsername}
          onEmailChange={setCreateEmail}
          onPasswordChange={setCreatePassword}
          onDisplayNameChange={setCreateDisplayName}
        />
      </FormDialog>

      {/* Edit dialog */}
      <FormDialog
        open={editUser !== null}
        onClose={() => setEditUser(null)}
        title="Edit User"
        onSubmit={handleEditSubmit}
        isLoading={editMutation.isPending}
        submitLabel="Save Changes"
        error={editError}
        errorId="user-edit-error"
      >
        <EditUserFields
          email={editEmail}
          displayName={editDisplayName}
          isActive={editIsActive}
          onEmailChange={setEditEmail}
          onDisplayNameChange={setEditDisplayName}
          onIsActiveChange={setEditIsActive}
        />
      </FormDialog>

      {/* T-254 — sessions, and the refresh-replay marker on each */}
      <UserSessionsDialog
        open={sessionsFor !== null}
        onClose={() => setSessionsFor(null)}
        userId={sessionsFor?.id ?? null}
        username={sessionsFor?.display_name ?? sessionsFor?.username ?? ""}
      />

      {/* Delete confirm */}
      <ConfirmDialog
        open={deleteUser !== null}
        onClose={() => setDeleteUser(null)}
        onConfirm={() => deleteUser && deleteMutation.mutate(deleteUser.id)}
        title="Delete User"
        // Says what actually happens, because it is irreversible and more
        // thorough than "delete" usually implies: the account's personal data is
        // overwritten, not merely hidden, so there is nothing to restore from.
        // The freed username is worth stating too — an administrator who
        // expected the name to stay reserved would otherwise find out by
        // accident.
        description={`Permanently delete "${deleteUser?.username}"? Their sessions end immediately and their personal data, passkeys and sign-in history are erased. The username and email become available again. This cannot be undone.`}
        isLoading={deleteMutation.isPending}
      />

      {/* Unlock confirm */}
      {userToUnlock !== null && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          aria-modal="true"
          role="dialog"
          aria-labelledby="unlock-dialog-title"
          aria-describedby="unlock-dialog-description"
        >
          <div
            className="absolute inset-0 bg-black/60 backdrop-blur-xs"
            onClick={
              unlockMutation.isPending
                ? undefined
                : () => setUserToUnlock(null)
            }
            aria-hidden="true"
          />
          <div className="relative z-10 glass-card w-full max-w-sm p-6 space-y-4">
            <h2
              id="unlock-dialog-title"
              className="text-lg font-semibold text-foreground"
            >
              Unlock Account
            </h2>
            <p
              id="unlock-dialog-description"
              className="text-sm text-muted-foreground"
            >
              Unlock{" "}
              <span className="text-foreground font-medium">
                {userToUnlock.username}
              </span>
              {"'"}s account? They will be able to log in immediately.
            </p>
            <div className="flex justify-end gap-3 pt-4 border-t border-primary/10">
              <button
                onClick={() => setUserToUnlock(null)}
                disabled={unlockMutation.isPending}
                className="inline-flex items-center justify-center px-4 py-2 text-sm font-medium rounded-md text-muted-foreground hover:bg-white/5 hover:text-foreground transition-colors focus:outline-hidden focus:ring-2 focus:ring-primary/40 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                onClick={() => unlockMutation.mutate(userToUnlock.id)}
                disabled={unlockMutation.isPending}
                className="inline-flex items-center justify-center min-w-[120px] px-4 py-2 text-sm font-medium rounded-md bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-500/30 transition-colors focus:outline-hidden focus:ring-2 focus:ring-cyan-400/40 disabled:opacity-50"
              >
                {unlockMutation.isPending ? (
                  <span className="animate-spin inline-block w-3.5 h-3.5 border-2 border-cyan-400 border-t-transparent rounded-full" />
                ) : (
                  "Unlock Account"
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
