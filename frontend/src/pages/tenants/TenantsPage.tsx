import { useState } from "react";
import { useNavigate } from "react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  orgService,
  tenantService,
  type Organization,
  type Tenant,
  type CreateTenantPayload,
  type UpdateTenantPayload,
} from "@/services/organizations";
import { PageHeader } from "@/components/PageHeader";
import { DataTable, type Column } from "@/components/DataTable";
import { FormDialog } from "@/components/FormDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { SearchInput } from "@/components/SearchInput";
import { StatusBadge } from "@/components/StatusBadge";
import { ToggleField } from "@/components/shared";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Eye, Pencil, Plus, Trash2 } from "lucide-react";
import { formatDate } from "@/lib/utils";
import { downloadTextFile } from "@/lib/download";
import { useToast } from "@/hooks/useToast";
import { getApiErrorMessage } from "@/lib/apiError";
import { invalidateEntity } from "@/lib/queryInvalidation";
import {
  useCanActOnOrganization,
  useOrganizationPrincipalReaches,
} from "@/lib/grantReach";
import { useAuthStore } from "@/stores/auth";

// ─── Enriched tenant type (includes org name for display) ─────────────────────

interface TenantWithOrg extends Tenant {
  org_name: string;
}

// ─── Create form fields ───────────────────────────────────────────────────────

interface CreateTenantFieldsProps {
  name: string;
  slug: string;
  description: string;
  orgId: string;
  organizations: Organization[];
  onNameChange: (v: string) => void;
  onSlugChange: (v: string) => void;
  onDescriptionChange: (v: string) => void;
  onOrgIdChange: (v: string) => void;
}

function CreateTenantFields({
  name,
  slug,
  description,
  orgId,
  organizations,
  onNameChange,
  onSlugChange,
  onDescriptionChange,
  onOrgIdChange,
}: CreateTenantFieldsProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="tenant-org">Organization *</Label>
        <select
          id="tenant-org"
          value={orgId}
          onChange={(e) => onOrgIdChange(e.target.value)}
          required
          className="flex w-full rounded-md px-3 py-2 text-sm bg-white/5 border border-primary/20 text-foreground placeholder:text-muted-foreground focus:outline-hidden focus:ring-2 focus:ring-primary/40 focus:border-primary transition-colors duration-200"
        >
          <option value="" className="bg-background text-foreground">
            Select organization...
          </option>
          {organizations.map((org) => (
            <option
              key={org.id}
              value={org.id}
              className="bg-background text-foreground"
            >
              {org.name}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-2">
        <Label htmlFor="tenant-name">Name *</Label>
        <Input
          id="tenant-name"
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="Production"
          required
          autoComplete="off"
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="tenant-slug">Slug *</Label>
        <Input
          id="tenant-slug"
          value={slug}
          onChange={(e) => onSlugChange(e.target.value)}
          placeholder="production"
          required
          autoComplete="off"
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="tenant-description">Description</Label>
        <Textarea
          id="tenant-description"
          value={description}
          onChange={(e) => onDescriptionChange(e.target.value)}
          placeholder="Optional description for this tenant"
          rows={3}
        />
      </div>
    </>
  );
}

// ─── Edit form fields ─────────────────────────────────────────────────────────

interface EditTenantFieldsProps {
  name: string;
  slug: string;
  description: string;
  isActive: boolean;
  onNameChange: (v: string) => void;
  onSlugChange: (v: string) => void;
  onDescriptionChange: (v: string) => void;
  onIsActiveChange: (v: boolean) => void;
}

function EditTenantFields({
  name,
  slug,
  description,
  isActive,
  onNameChange,
  onSlugChange,
  onDescriptionChange,
  onIsActiveChange,
}: EditTenantFieldsProps) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor="edit-tenant-name">Name *</Label>
        <Input
          id="edit-tenant-name"
          value={name}
          onChange={(e) => onNameChange(e.target.value)}
          placeholder="Production"
          required
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="edit-tenant-slug">Slug *</Label>
        <Input
          id="edit-tenant-slug"
          value={slug}
          onChange={(e) => onSlugChange(e.target.value)}
          placeholder="production"
          required
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="edit-tenant-description">Description</Label>
        <Textarea
          id="edit-tenant-description"
          value={description}
          onChange={(e) => onDescriptionChange(e.target.value)}
          placeholder="Optional description for this tenant"
          rows={3}
        />
      </div>
      <ToggleField
        id="edit-tenant-active"
        label="Active"
        checked={isActive}
        onChange={onIsActiveChange}
      />
    </>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────────

export function TenantsPage() {
  const navigate = useNavigate();
  const canActOnOrganization = useCanActOnOrganization();
  const reachesTenant = useOrganizationPrincipalReaches();
  const queryClient = useQueryClient();
  const { toast } = useToast();

  // ─── Search state ──────────────────────────────────────────────────────────
  const [search, setSearch] = useState("");

  // ─── Fetch organizations (for select & name mapping) ───────────────────────
  const { data: listed = [], isLoading: isLoadingOrgs } = useQuery({
    queryKey: ["organizations"],
    queryFn: () => orgService.list(),
  });
  // A deployment operator's list also names organizations it cannot act in
  // (#1116): their tenants are refused, so only the own one is used here.
  const ownOrgId = useAuthStore((s) => s.user?.org_id);
  const organizations = ownOrgId
    ? listed.filter((o) => o.id === ownOrgId)
    : listed;

  // ─── Fetch tenants across all organizations ────────────────────────────────
  const { data: tenants = [], isLoading: isLoadingTenants } = useQuery({
    queryKey: ["tenants", organizations.map((o) => o.id)],
    queryFn: async () => {
      if (organizations.length === 0) return [];
      const results = await Promise.all(
        organizations.map((org) =>
          tenantService.list(org.id).then((list) =>
            list.map((t) => ({
              ...t,
              org_name: org.name,
            }))
          )
        )
      );
      return results.flat();
    },
    enabled: organizations.length > 0,
  });

  // ─── Filter tenants by search ──────────────────────────────────────────────
  const filteredTenants = search
    ? tenants.filter(
        (t) =>
          t.name.toLowerCase().includes(search.toLowerCase()) ||
          t.slug.toLowerCase().includes(search.toLowerCase()) ||
          t.org_name.toLowerCase().includes(search.toLowerCase())
      )
    : tenants;

  function handleSearchChange(value: string) {
    setSearch(value);
  }

  // ─── Create state ──────────────────────────────────────────────────────────
  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState("");
  const [createSlug, setCreateSlug] = useState("");
  const [createDescription, setCreateDescription] = useState("");
  const [createOrgId, setCreateOrgId] = useState("");
  const [createError, setCreateError] = useState("");

  const createMutation = useMutation({
    mutationFn: ({
      orgId,
      payload,
    }: {
      orgId: string;
      payload: CreateTenantPayload;
    }) => tenantService.create(orgId, payload),
    onSuccess: () => {
      invalidateEntity(queryClient, "tenants");
      setCreateOpen(false);
      resetCreateForm();
    },
    onError: (err: unknown) => {
      setCreateError(
        err instanceof Error ? err.message : "Failed to create tenant."
      );
    },
  });

  function resetCreateForm() {
    setCreateName("");
    setCreateSlug("");
    setCreateDescription("");
    setCreateOrgId("");
    setCreateError("");
  }

  function handleCreateSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setCreateError("");
    if (!createOrgId) {
      setCreateError("Please select an organization.");
      return;
    }
    if (!createName.trim() || !createSlug.trim()) {
      setCreateError("Name and slug are required.");
      return;
    }
    const description = createDescription.trim();
    createMutation.mutate({
      orgId: createOrgId,
      payload: {
        name: createName.trim(),
        slug: createSlug.trim(),
        metadata: description ? { description } : undefined,
      },
    });
  }

  // ─── Edit state ────────────────────────────────────────────────────────────
  const [editTenant, setEditTenant] = useState<TenantWithOrg | null>(null);
  const [editName, setEditName] = useState("");
  const [editSlug, setEditSlug] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [editIsActive, setEditIsActive] = useState(true);
  const [editError, setEditError] = useState("");

  const editMutation = useMutation({
    mutationFn: ({
      orgId,
      tenantId,
      payload,
    }: {
      orgId: string;
      tenantId: string;
      payload: UpdateTenantPayload;
    }) => tenantService.update(orgId, tenantId, payload),
    onSuccess: () => {
      invalidateEntity(queryClient, "tenants");
      setEditTenant(null);
    },
    onError: (err: unknown) => {
      setEditError(
        err instanceof Error ? err.message : "Failed to update tenant."
      );
    },
  });

  function openEdit(tenant: TenantWithOrg) {
    setEditTenant(tenant);
    setEditName(tenant.name);
    setEditSlug(tenant.slug);
    setEditDescription(
      (tenant.metadata?.description as string | undefined) ?? ""
    );
    setEditIsActive(tenant.status === "Active");
    setEditError("");
  }

  function handleEditSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setEditError("");
    if (!editTenant || !editName.trim() || !editSlug.trim()) {
      setEditError("Name and slug are required.");
      return;
    }
    const description = editDescription.trim();
    editMutation.mutate({
      orgId: editTenant.organization_id,
      tenantId: editTenant.id,
      payload: {
        name: editName.trim(),
        slug: editSlug.trim(),
        status: editIsActive ? "Active" : "Suspended",
        metadata: { ...editTenant.metadata, description },
      },
    });
  }

  // ─── Delete state ──────────────────────────────────────────────────────────
  const [deleteTenant, setDeleteTenant] = useState<TenantWithOrg | null>(null);

  /**
   * T-118: deleting a tenant destroys its audit trail, so the server refuses
   * unless the trail was exported in the last six hours. The dialog therefore
   * exports first and hands the file to the operator, then deletes — one
   * confirmation, two steps, and the operator ends up holding the evidence
   * rather than being told after the fact that they should have kept it.
   *
   * If the export fails, the delete is not attempted: `onError` fires and the
   * tenant is left exactly as it was.
   */
  const deleteMutation = useMutation({
    mutationFn: async ({
      orgId,
      tenantId,
      slug,
    }: {
      orgId: string;
      tenantId: string;
      slug: string;
    }) => {
      const ndjson = await tenantService.exportAudit(orgId, tenantId);
      downloadTextFile(
        `axiam-audit-${slug}-${new Date().toISOString().replace(/[:.]/g, "-")}.ndjson`,
        ndjson,
        "application/x-ndjson"
      );
      await tenantService.remove(orgId, tenantId);
    },
    onSuccess: () => {
      invalidateEntity(queryClient, "tenants");
      setDeleteTenant(null);
    },
    // CQ-F09: previously silent on failure — mirrors the create/edit
    // mutations' onError (which surface the message near the field), using
    // the app-wide toast convention (useCrudMutations, CQ-F15) since
    // ConfirmDialog has no inline error slot.
    onError: (err: unknown) => {
      toast({
        description: getApiErrorMessage(err),
        variant: "destructive",
      });
    },
  });

  // ─── Table columns ────────────────────────────────────────────────────────
  const columns: Column<TenantWithOrg>[] = [
    {
      key: "name",
      header: "Name",
      render: (row) => (
        <span className="font-medium text-foreground/90">{row.name}</span>
      ),
    },
    {
      key: "slug",
      header: "Slug",
      render: (row) => (
        <code className="text-xs bg-white/5 px-1.5 py-0.5 rounded text-muted-foreground">
          {row.slug}
        </code>
      ),
    },
    {
      key: "org_name",
      header: "Organization",
      render: (row) => (
        <span className="text-muted-foreground text-sm">
          {row.org_name}
        </span>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (row) => (
        <StatusBadge
          status={row.status === "Active" ? "active" : "suspended"}
        />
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
      width: "w-28",
      render: (row) => (
        <div className="flex items-center gap-1">
          {canActOnOrganization && (
            <button
              aria-label={`Edit ${row.name}`}
              onClick={() => openEdit(row)}
              className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
            >
              <Pencil size={14} />
            </button>
          )}
          {/* The tenant record is the organization's, like the roster:
              `GET /organizations/{org}/tenants/{tenant}` calls
              `require_organization_principal_for_tenant`, which serves it to an
              organization principal whose reach covers that tenant and answers
              403 to everybody else, a tenant's own administrator for its own
              tenant included (SA-02, reviews QR8-1 and QR9-2). */}
          {reachesTenant(row.id) && (
            <button
              aria-label={`View ${row.name}`}
              onClick={() =>
                navigate(`/organizations/${row.organization_id}/tenants/${row.id}`)
              }
              className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
            >
              <Eye size={14} />
            </button>
          )}
          {canActOnOrganization && (
            <button
              aria-label={`Delete ${row.name}`}
              onClick={() => setDeleteTenant(row)}
              className="p-1.5 rounded hover:bg-destructive/20 text-muted-foreground hover:text-destructive transition-colors"
            >
              <Trash2 size={14} />
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div>
      <PageHeader
        title="Tenants"
        description={
          canActOnOrganization
            ? "Manage the tenants of your organization. Tenants provide full data isolation."
            : "The tenants you administer. Tenants provide full data isolation."
        }
        action={
          // The tenant roster belongs to the organization: creating one, like
          // renaming or deleting one, is refused to any principal that does not
          // live in the organization scope. Rendering the button anyway was the
          // reported defect — it opened a dialog whose submit answered 403.
          canActOnOrganization ? (
            <Button
              onClick={() => {
                resetCreateForm();
                setCreateOpen(true);
              }}
            >
              <Plus size={16} />
              New Tenant
            </Button>
          ) : undefined
        }
      />

      {/* Search + count */}
      <div className="flex items-center justify-between gap-4 mb-4">
        <SearchInput
          value={search}
          onChange={handleSearchChange}
          placeholder="Search tenants..."
          className="max-w-sm"
        />
        <span className="text-sm text-muted-foreground shrink-0">
          {filteredTenants.length} tenant{filteredTenants.length !== 1 ? "s" : ""}
        </span>
      </div>

      <DataTable
        columns={columns}
        data={filteredTenants}
        isLoading={isLoadingOrgs || isLoadingTenants}
        emptyMessage="No tenants found."
      />

      {/* Create dialog */}
      <FormDialog
        open={createOpen}
        onClose={() => {
          setCreateOpen(false);
          resetCreateForm();
        }}
        title="New Tenant"
        onSubmit={handleCreateSubmit}
        isLoading={createMutation.isPending}
        submitLabel="Create"
        error={createError}
        errorId="tenant-create-error"
      >
        <CreateTenantFields
          name={createName}
          slug={createSlug}
          description={createDescription}
          orgId={createOrgId}
          organizations={organizations}
          onNameChange={setCreateName}
          onSlugChange={setCreateSlug}
          onDescriptionChange={setCreateDescription}
          onOrgIdChange={setCreateOrgId}
        />
      </FormDialog>

      {/* Edit dialog */}
      <FormDialog
        open={editTenant !== null}
        onClose={() => setEditTenant(null)}
        title="Edit Tenant"
        onSubmit={handleEditSubmit}
        isLoading={editMutation.isPending}
        submitLabel="Save Changes"
        error={editError}
        errorId="tenant-edit-error"
      >
        <EditTenantFields
          name={editName}
          slug={editSlug}
          description={editDescription}
          isActive={editIsActive}
          onNameChange={setEditName}
          onSlugChange={setEditSlug}
          onDescriptionChange={setEditDescription}
          onIsActiveChange={setEditIsActive}
        />
      </FormDialog>

      {/* Delete confirm */}
      <ConfirmDialog
        open={deleteTenant !== null}
        onClose={() => setDeleteTenant(null)}
        onConfirm={() =>
          deleteTenant &&
          deleteMutation.mutate({
            orgId: deleteTenant.organization_id,
            tenantId: deleteTenant.id,
            slug: deleteTenant.slug,
          })
        }
        title="Delete Tenant"
        description={`Delete "${deleteTenant?.name}"? This removes all data within this tenant, including its audit trail, and cannot be undone. Its audit trail will be downloaded to this browser first — keep that file if your retention obligations require it.`}
        isLoading={deleteMutation.isPending}
      />
    </div>
  );
}
