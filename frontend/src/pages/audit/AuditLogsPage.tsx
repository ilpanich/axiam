import { useState, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ChevronDown, ChevronUp, X } from "lucide-react";
import {
  auditService,
  type AuditLog,
  type AuditFilters,
  type AuditOutcome,
} from "@/services/audit";
import { PageHeader } from "@/components/PageHeader";
import { DataTable, type Column } from "@/components/DataTable";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn, formatDateTime } from "@/lib/utils";
import { usePermissions } from "@/hooks/usePermissions";
import { useCanActOnOrganization } from "@/lib/grantReach";

// ─── Outcome badge ────────────────────────────────────────────────────────────

function OutcomeBadge({ outcome }: { outcome: AuditLog["outcome"] }) {
  const ok = outcome === "Success";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-xs font-medium border",
        ok
          ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
          : "bg-red-500/15 text-red-400 border-red-500/30"
      )}
    >
      <span
        className={cn("w-1.5 h-1.5 rounded-full", ok ? "bg-emerald-400" : "bg-red-400")}
        aria-hidden="true"
      />
      {outcome}
    </span>
  );
}

// ─── T21.4 — dynamic client registration events ────────────────────────────

/**
 * Mirrors the events `crates/axiam-api-rest/src/handlers/dcr.rs` emits under
 * `target: "axiam::audit"`. Named rather than left to the generic renderer so
 * an operator scanning the trail can spot a self-registration event — one an
 * unrelated party caused, not an administrator — without reading `action`
 * strings closely.
 */
const DCR_AUDIT_ACTIONS = new Set([
  "oauth2.client_registered",
  "oauth2.client_registration_refused",
  "oauth2.registration_token_created",
  "oauth2.registration_token_revoked",
]);

function isDcrAuditAction(action: string): boolean {
  return DCR_AUDIT_ACTIONS.has(action);
}

function DcrEventBadge() {
  return (
    <span
      title="RFC 7591 dynamic client registration event"
      className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-fuchsia-500/15 text-fuchsia-400 border border-fuchsia-500/30"
    >
      DCR
    </span>
  );
}

// ─── #741 — provenance of an ingested row ──────────────────────────────────

/**
 * The AMQP consumer stamps `metadata.ingested_via = "amqp"` on every row it
 * persists, after the producer's own metadata, so a producer cannot clear or
 * change it. The server's own rows never carry the key. A row with the badge
 * was reported by a holder of the tenant's signing subkey, not observed by the
 * server — the forgery residual `docs/admin/README.md` describes. The stamp
 * starts with 1.1.2: a row ingested before the upgrade has no badge although
 * it arrived over AMQP, so no badge means server-written only for rows
 * written after the upgrade.
 */
function isIngestedViaAmqp(metadata: AuditLog["metadata"]): boolean {
  return metadata?.ingested_via === "amqp";
}

function IngestedBadge() {
  return (
    <span
      title="Reported by an external producer over AMQP; not observed by the server"
      className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-500/15 text-amber-400 border border-amber-500/30"
    >
      AMQP
    </span>
  );
}

// ─── Details expander ─────────────────────────────────────────────────────────

function DetailsExpander({
  details,
}: {
  details: Record<string, unknown> | undefined;
}) {
  const [open, setOpen] = useState(false);

  if (!details || Object.keys(details).length === 0) {
    return <span className="text-muted-foreground text-xs">—</span>;
  }

  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1 text-xs text-primary hover:text-primary/80 transition-colors focus:outline-hidden focus:ring-1 focus:ring-primary/40 rounded"
        aria-expanded={open}
      >
        {open ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
        {open ? "Hide" : "Show"}
      </button>
      {open && (
        <pre className="mt-2 text-xs text-foreground/70 bg-white/[0.04] border border-white/10 rounded p-2 overflow-x-auto max-w-xs whitespace-pre-wrap break-all">
          {JSON.stringify(details, null, 2)}
        </pre>
      )}
    </div>
  );
}

// ─── Scope switch ─────────────────────────────────────────────────────────────

type AuditScope = "tenant" | "system";

/**
 * Switches between the tenant trail and the system trail.
 *
 * Rendered only when the operator holds `audit_logs:list_system` AND can act
 * on the whole organization (`useCanActOnOrganization`) — the tenant list is
 * self-service for every authenticated user, the system list is not, and
 * showing a tab that always 403s teaches nothing. The server's `list_system`
 * checks both: the permission, then `require_organization_principal`, which
 * refuses a principal outside the organization scope and one whose roles are
 * restricted to particular tenants, whatever it holds (SA-02, review QR9-1).
 */
function ScopeSwitch({
  scope,
  onChange,
}: {
  scope: AuditScope;
  onChange: (s: AuditScope) => void;
}) {
  const scopes: { id: AuditScope; label: string; hint: string }[] = [
    {
      id: "tenant",
      label: "Tenant",
      hint: "Actions taken within this tenant.",
    },
    {
      id: "system",
      label: "System",
      hint: "System entries recorded for your organization — SCIM provisioning calls, requests to your organization's routes without a usable token, and deleted or purged tenants. Entries from before the upgrade, and requests that name no organization, are not shown.",
    },
  ];

  return (
    <div
      className="flex gap-1 border-b border-primary/10 mb-4"
      role="tablist"
      aria-label="Audit log scope"
    >
      {scopes.map((s) => (
        <button
          key={s.id}
          role="tab"
          type="button"
          aria-selected={scope === s.id}
          title={s.hint}
          onClick={() => onChange(s.id)}
          className={cn(
            "px-4 py-2.5 text-sm font-medium transition-all duration-200 border-b-2 -mb-px focus:outline-hidden focus:ring-2 focus:ring-primary/40 focus:ring-inset rounded-t",
            scope === s.id
              ? "border-primary text-primary"
              : "border-transparent text-muted-foreground hover:text-foreground hover:border-white/20"
          )}
        >
          {s.label}
        </button>
      ))}
    </div>
  );
}

// ─── Filter bar ───────────────────────────────────────────────────────────────

interface FilterBarProps {
  actor: string;
  action: string;
  outcome: "" | AuditOutcome;
  from: string;
  to: string;
  onActorChange: (v: string) => void;
  onActionChange: (v: string) => void;
  onOutcomeChange: (v: "" | AuditOutcome) => void;
  onFromChange: (v: string) => void;
  onToChange: (v: string) => void;
  onClear: () => void;
  hasFilters: boolean;
}

function FilterBar({
  actor,
  action,
  outcome,
  from,
  to,
  onActorChange,
  onActionChange,
  onOutcomeChange,
  onFromChange,
  onToChange,
  onClear,
  hasFilters,
}: FilterBarProps) {
  return (
    <div className="flex flex-wrap items-end gap-3 mb-4 p-4 rounded-xl border border-white/8 bg-white/[0.02]">
      <div className="flex-1 min-w-36 space-y-1">
        <label htmlFor="filter-actor" className="text-xs font-medium text-muted-foreground">
          Actor
        </label>
        <Input
          id="filter-actor"
          value={actor}
          onChange={(e) => onActorChange(e.target.value)}
          placeholder="Username or ID"
          className="h-8 text-sm"
        />
      </div>

      <div className="flex-1 min-w-36 space-y-1">
        <label htmlFor="filter-action" className="text-xs font-medium text-muted-foreground">
          Action
        </label>
        <Input
          id="filter-action"
          value={action}
          onChange={(e) => onActionChange(e.target.value)}
          placeholder="e.g. user.created"
          className="h-8 text-sm"
        />
      </div>

      <div className="flex-1 min-w-32 space-y-1">
        <label htmlFor="filter-outcome" className="text-xs font-medium text-muted-foreground">
          Outcome
        </label>
        <select
          id="filter-outcome"
          value={outcome}
          onChange={(e) =>
            onOutcomeChange(e.target.value as "" | AuditOutcome)
          }
          className="h-8 w-full text-sm rounded-md border border-input bg-background/50 px-2 text-foreground focus:outline-hidden focus:ring-2 focus:ring-primary/40"
        >
          <option value="">All</option>
          <option value="Success">Success</option>
          <option value="Failure">Failure</option>
          <option value="Denied">Denied</option>
        </select>
      </div>

      <div className="flex-1 min-w-32 space-y-1">
        <label htmlFor="filter-from" className="text-xs font-medium text-muted-foreground">
          From
        </label>
        <Input
          id="filter-from"
          type="date"
          value={from}
          onChange={(e) => onFromChange(e.target.value)}
          className="h-8 text-sm"
        />
      </div>

      <div className="flex-1 min-w-32 space-y-1">
        <label htmlFor="filter-to" className="text-xs font-medium text-muted-foreground">
          To
        </label>
        <Input
          id="filter-to"
          type="date"
          value={to}
          onChange={(e) => onToChange(e.target.value)}
          className="h-8 text-sm"
        />
      </div>

      {hasFilters && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={onClear}
          className="h-8 gap-1.5 text-muted-foreground hover:text-foreground"
        >
          <X size={14} />
          Clear
        </Button>
      )}
    </div>
  );
}

// ─── Main page ────────────────────────────────────────────────────────────────

const PER_PAGE = 20;

export function AuditLogsPage() {
  const { can } = usePermissions();
  // The two trails are separate endpoints, not a filter: system entries carry
  // the nil tenant id and are invisible to the tenant-scoped list, so there is
  // no query that returns both.
  const canActOnOrganization = useCanActOnOrganization();
  const canReadSystem = can("audit_logs:list_system") && canActOnOrganization;
  const [scope, setScope] = useState<AuditScope>("tenant");

  // Raw filter inputs (undbounced for actors/actions)
  const [actorInput, setActorInput] = useState("");
  const [actionInput, setActionInput] = useState("");
  const [outcome, setOutcome] = useState<"" | AuditOutcome>("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [page, setPage] = useState(1);

  // Simple debounce for text inputs to avoid hammering the API
  const [actorDebounced, setActorDebounced] = useState("");
  const [actionDebounced, setActionDebounced] = useState("");
  const [actorTimer, setActorTimer] = useState<ReturnType<typeof setTimeout> | null>(null);
  const [actionTimer, setActionTimer] = useState<ReturnType<typeof setTimeout> | null>(null);

  // Clear pending debounce timers on unmount to prevent state updates after unmount
  useEffect(() => {
    return () => {
      if (actorTimer) clearTimeout(actorTimer);
      if (actionTimer) clearTimeout(actionTimer);
    };
  }, [actorTimer, actionTimer]);

  function handleActorChange(v: string) {
    setActorInput(v);
    if (actorTimer) clearTimeout(actorTimer);
    const t = setTimeout(() => {
      setActorDebounced(v);
      setPage(1);
    }, 400);
    setActorTimer(t);
  }

  function handleActionChange(v: string) {
    setActionInput(v);
    if (actionTimer) clearTimeout(actionTimer);
    const t = setTimeout(() => {
      setActionDebounced(v);
      setPage(1);
    }, 400);
    setActionTimer(t);
  }

  function handleOutcomeChange(v: "" | AuditOutcome) {
    setOutcome(v);
    setPage(1);
  }

  function handleFromChange(v: string) {
    setFrom(v);
    setPage(1);
  }

  function handleToChange(v: string) {
    setTo(v);
    setPage(1);
  }

  function clearFilters() {
    if (actorTimer) clearTimeout(actorTimer);
    if (actionTimer) clearTimeout(actionTimer);
    setActorTimer(null);
    setActionTimer(null);
    setActorInput("");
    setActorDebounced("");
    setActionInput("");
    setActionDebounced("");
    setOutcome("");
    setFrom("");
    setTo("");
    setPage(1);
  }

  const hasFilters =
    actorInput !== "" ||
    actionInput !== "" ||
    outcome !== "" ||
    from !== "" ||
    to !== "";

  const filters: AuditFilters = {
    offset: (page - 1) * PER_PAGE,
    limit: PER_PAGE,
    actor_id: actorDebounced || undefined,
    action: actionDebounced || undefined,
    outcome: outcome || undefined,
    from: from || undefined,
    to: to || undefined,
  };

  const { data, isLoading } = useQuery({
    queryKey: ["audit-logs", scope, filters],
    queryFn: () =>
      scope === "system"
        ? auditService.listSystem(filters)
        : auditService.list(filters),
    placeholderData: (prev) => prev,
  });

  const logs = data?.items ?? [];
  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PER_PAGE));

  // ─── Table columns ─────────────────────────────────────────────────────────

  const columns: Column<AuditLog>[] = [
    {
      key: "timestamp",
      header: "Timestamp",
      render: (row) => (
        <span className="text-sm text-foreground/80 whitespace-nowrap">
          {formatDateTime(row.timestamp)}
        </span>
      ),
    },
    {
      key: "actor",
      header: "Actor",
      render: (row) => (
        <div className="text-sm max-w-[150px]">
          <span className="font-medium truncate block" title={row.actor_id}>
            {row.actor_id}
          </span>
          <span className="block text-[11px] text-muted-foreground">{row.actor_type}</span>
        </div>
      ),
    },
    {
      key: "action",
      header: "Action",
      render: (row) => (
        <div className="flex items-center gap-1.5">
          <span
            className={cn(
              "text-sm font-mono",
              row.outcome === "Success" ? "text-blue-400" : "text-red-400"
            )}
          >
            {row.action}
          </span>
          {isDcrAuditAction(row.action) && <DcrEventBadge />}
          {isIngestedViaAmqp(row.metadata) && <IngestedBadge />}
        </div>
      ),
    },
    {
      key: "resource",
      header: "Resource",
      render: (row) =>
        row.resource_id ? (
          <span
            className="block text-xs text-muted-foreground font-mono truncate max-w-[120px]"
            title={row.resource_id}
          >
            {row.resource_id}
          </span>
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
    {
      key: "outcome",
      header: "Outcome",
      render: (row) => <OutcomeBadge outcome={row.outcome} />,
    },
    {
      key: "ip_address",
      header: "IP Address",
      render: (row) => (
        <span className="text-sm text-muted-foreground font-mono">
          {row.ip_address ?? "—"}
        </span>
      ),
    },
    {
      key: "details",
      header: "Details",
      render: (row) => <DetailsExpander details={row.metadata ?? undefined} />,
    },
  ];

  return (
    <div>
      <PageHeader
        title="Audit Logs"
        description={
          scope === "system"
            ? "Append-only record of the system entries recorded for your organization, which carry no tenant. Entries from before the upgrade and requests that name no organization are not shown."
            : "Append-only record of all actions performed in this tenant."
        }
      />

      {canReadSystem && (
        <ScopeSwitch
          scope={scope}
          onChange={(s) => {
            setScope(s);
            // The two trails do not share a page count, so an offset carried
            // across the switch would land on an empty page.
            setPage(1);
          }}
        />
      )}

      <FilterBar
        actor={actorInput}
        action={actionInput}
        outcome={outcome}
        from={from}
        to={to}
        onActorChange={handleActorChange}
        onActionChange={handleActionChange}
        onOutcomeChange={handleOutcomeChange}
        onFromChange={handleFromChange}
        onToChange={handleToChange}
        onClear={clearFilters}
        hasFilters={hasFilters}
      />

      <DataTable
        columns={columns}
        data={logs}
        isLoading={isLoading}
        emptyMessage="No audit log entries found."
      />

      {/* Pagination */}
      <div className="mt-4 flex items-center justify-between gap-4">
        <p className="text-sm text-muted-foreground">
          {total > 0
            ? `Page ${page} of ${totalPages} (${total} total records)`
            : "No records"}
        </p>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            disabled={page === 1 || isLoading}
            aria-label="Previous page"
          >
            <ChevronLeft size={14} />
            Prev
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            disabled={page === totalPages || isLoading}
            aria-label="Next page"
          >
            Next
            <ChevronRight size={14} />
          </Button>
        </div>
      </div>
    </div>
  );
}
