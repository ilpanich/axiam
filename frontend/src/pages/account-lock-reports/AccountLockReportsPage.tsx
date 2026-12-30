import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Eye } from "lucide-react";
import {
  ACCOUNT_LOCK_REPORTS_PATH,
  RESOLUTION_NOTE_MAX,
  accountLockReportService,
  type AccountLockReport,
  type AccountLockReportStatus,
  type UnlockOutcome,
} from "@/services/accountLockReports";
import { PageHeader } from "@/components/PageHeader";
import { DataTable, type Column } from "@/components/DataTable";
import { PaginationControls } from "@/components/ListToolbar";
import { FormDialog } from "@/components/FormDialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { usePaginatedList } from "@/hooks/usePaginatedList";
import { useToast } from "@/hooks/useToast";
import { getApiErrorMessage } from "@/lib/apiError";
import { invalidateEntity } from "@/lib/queryInvalidation";
import { cn, formatDateTime } from "@/lib/utils";

type StatusFilter = AccountLockReportStatus | "all";

function ReportStatus({ status }: { status: AccountLockReportStatus }) {
  return (
    <span
      className={cn(
        "inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border",
        status === "open"
          ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
          : "bg-muted/40 text-muted-foreground border-border",
      )}
    >
      {status === "open" ? "Open" : "Resolved"}
    </span>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-3 gap-2 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="col-span-2 break-all text-foreground">{children}</dd>
    </div>
  );
}

const OUTCOME_LABEL: Record<UnlockOutcome, string> = {
  restore_previous: "Previous address restored",
  reject_report: "Report rejected, new address kept",
};

/**
 * The account-lock reports of the caller's tenant (O-7).
 *
 * A report is filed when the owner of an account's previous email address
 * follows the "this wasn't me" link in the change notice: the account is then
 * locked and back on that address. Whether the request is genuine is the
 * reviewer's call, made out of band; this page shows what AXIAM recorded and
 * carries the one action, unlock, for which the reviewer chooses where the
 * password-reset mail goes (O-7b): the previous address or the reported one.
 */
export function AccountLockReportsPage() {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("open");

  const { items, isLoading, page, totalPages, total, setPage } =
    usePaginatedList<AccountLockReport>(
      ["account-lock-reports"],
      ACCOUNT_LOCK_REPORTS_PATH,
      { params: statusFilter === "all" ? {} : { status: statusFilter } },
    );

  const [selected, setSelected] = useState<AccountLockReport | null>(null);
  const [note, setNote] = useState("");
  const [outcome, setOutcome] = useState<UnlockOutcome | null>(null);
  const [error, setError] = useState("");

  const unlockMutation = useMutation({
    mutationFn: ({
      id,
      chosen,
      resolutionNote,
    }: {
      id: string;
      chosen: UnlockOutcome;
      resolutionNote: string;
    }) => accountLockReportService.unlock(id, chosen, resolutionNote),
    onSuccess: (result) => {
      invalidateEntity(queryClient, "account-lock-reports");
      setSelected(null);
      // An account left `Inactive` gets no mail, and the forgotten-password
      // page cannot help it until it is reactivated.
      const noMail =
        result.account_status === "Inactive"
          ? "Account unlocked. It is still inactive, so no reset mail was sent. Reactivate the account first; the user can then use the forgotten-password page."
          : "Account unlocked. No reset mail could be sent; the user must use the forgotten-password page.";
      toast({
        description: result.password_reset_sent
          ? "Account unlocked. A password-reset mail was sent to the address you chose."
          : noMail,
      });
    },
    onError: (err: unknown) => {
      const msg = getApiErrorMessage(err);
      setError(msg);
      toast({ description: msg, variant: "destructive" });
    },
  });

  function openReport(report: AccountLockReport) {
    setSelected(report);
    setNote("");
    setOutcome(null);
    setError("");
  }

  function handleUnlock(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!selected) return;
    if (!outcome) {
      setError("Choose where the password-reset mail goes.");
      return;
    }
    const trimmed = note.trim();
    if (!trimmed) {
      setError("Record why you judged the request genuine.");
      return;
    }
    if (trimmed.length > RESOLUTION_NOTE_MAX) {
      setError(`The note is limited to ${RESOLUTION_NOTE_MAX} characters.`);
      return;
    }
    unlockMutation.mutate({ id: selected.id, chosen: outcome, resolutionNote: trimmed });
  }

  const columns: Column<AccountLockReport>[] = [
    {
      key: "old_email",
      header: "Previous address",
      render: (row) => (
        <span className="text-sm">
          {row.old_email}
          {!row.previous_address_restored && (
            <span className="ml-2 text-xs text-amber-400">(not restored)</span>
          )}
        </span>
      ),
    },
    {
      key: "new_email",
      header: "Reported address",
      render: (row) => (
        <span className="text-sm text-muted-foreground">{row.new_email}</span>
      ),
    },
    {
      key: "reported_at",
      header: "Reported",
      render: (row) => (
        <span className="text-sm text-muted-foreground">
          {formatDateTime(row.reported_at)}
        </span>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (row) => <ReportStatus status={row.status} />,
    },
    {
      key: "actions",
      header: "Actions",
      width: "w-20",
      render: (row) => (
        <button
          aria-label={`Review the report for ${row.old_email}`}
          onClick={() => openReport(row)}
          className="p-1.5 rounded hover:bg-white/10 text-muted-foreground hover:text-foreground transition-colors"
        >
          <Eye size={14} />
        </button>
      ),
    },
  ];

  const isOpen = selected?.status === "open";

  return (
    <div>
      <PageHeader
        title="Account-lock reports"
        description="Accounts locked by the owner of their previous email address after an unrequested address change."
      />

      <div className="mb-4 flex items-center gap-2">
        <Label htmlFor="lock-report-status">Status</Label>
        <select
          id="lock-report-status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as StatusFilter);
            setPage(() => 1);
          }}
          className="h-9 rounded-md px-3 py-1 text-sm bg-white/5 border border-primary/20 text-foreground"
        >
          <option value="open">Open</option>
          <option value="resolved">Resolved</option>
          <option value="all">All</option>
        </select>
      </div>

      <DataTable
        columns={columns}
        data={items}
        isLoading={isLoading}
        getRowKey={(row) => row.id}
        emptyMessage="No account-lock reports."
      />

      <PaginationControls
        page={page}
        totalPages={totalPages}
        total={total}
        onPageChange={setPage}
      />

      <FormDialog
        open={selected !== null}
        onClose={() => setSelected(null)}
        title="Account-lock report"
        onSubmit={handleUnlock}
        isLoading={unlockMutation.isPending}
        submitLabel="Unlock and reset password"
        readOnly={!isOpen}
        error={error}
        errorId="lock-report-error"
      >
        {selected && (
          <div className="space-y-4">
            <dl className="space-y-2">
              <Field label="Status">
                <ReportStatus status={selected.status} />
              </Field>
              <Field label="User ID">{selected.user_id}</Field>
              {selected.previous_status && (
                <Field label="Account status before the lock">
                  {selected.previous_status === "PendingVerification"
                    ? "Pending verification"
                    : selected.previous_status}
                </Field>
              )}
              <Field label="Previous address">{selected.old_email}</Field>
              <Field label="Reported address">{selected.new_email}</Field>
              <Field label="Previous address restored">
                {selected.previous_address_restored
                  ? "Yes"
                  : "No: it belongs to another account"}
              </Field>
              <Field label="Account address after the lock">
                {selected.current_email ?? "Unknown"}
              </Field>
              <Field label="Lock completed">
                {selected.lock_incomplete
                  ? "No: the unlock finishes removing credentials and sessions"
                  : "Yes"}
              </Field>
              {selected.outcome && (
                <Field label="Outcome">{OUTCOME_LABEL[selected.outcome]}</Field>
              )}
              <Field label="Address changed">{formatDateTime(selected.changed_at)}</Field>
              <Field label="Reported">{formatDateTime(selected.reported_at)}</Field>
              {selected.resolved_at && (
                <Field label="Resolved">{formatDateTime(selected.resolved_at)}</Field>
              )}
              {selected.resolved_by && (
                <Field label="Resolved by">{selected.resolved_by}</Field>
              )}
              {selected.resolution_note && (
                <Field label="Resolution note">{selected.resolution_note}</Field>
              )}
            </dl>
            {!!selected.address_history?.length && (
              <div className="space-y-2 text-sm">
                <p id="lock-report-history" className="font-medium">
                  Address changes before the report
                </p>
                <ol aria-labelledby="lock-report-history" className="space-y-1">
                  {selected.address_history.map((change, index) => (
                    <li key={index} className="break-all">
                      <span className="text-muted-foreground">
                        {formatDateTime(change.changed_at)}:
                      </span>{" "}
                      {change.old_email} to {change.new_email}
                    </li>
                  ))}
                </ol>
                <p className="text-xs text-muted-foreground">
                  The last seven days, oldest first. Every address changed away
                  from here was verified; a change away from an unverified
                  address is not listed. To put the account on another address,
                  edit the user after the unlock.
                </p>
              </div>
            )}
            {isOpen && (
              <>
                <p className="text-xs text-muted-foreground">
                  Confirm who the person is through a channel you already trust
                  (their manager, a phone number on record, in person), never by
                  replying to either address. Unlocking replaces the account&apos;s
                  password, ends its sessions and sends a password-reset mail to
                  the address you choose.
                </p>
                <fieldset className="space-y-2">
                  <legend className="text-sm font-medium">Send the reset mail to *</legend>
                  <label className="flex items-start gap-2 text-sm">
                    <input
                      type="radio"
                      name="lock-report-outcome"
                      value="restore_previous"
                      checked={outcome === "restore_previous"}
                      onChange={() => setOutcome("restore_previous")}
                    />
                    <span>
                      The previous address, {selected.old_email} (the report is
                      genuine)
                      {!selected.previous_address_restored && (
                        <span className="block text-xs text-amber-400">
                          It belonged to another account at the lock; the unlock
                          is refused while it still does.
                        </span>
                      )}
                    </span>
                  </label>
                  <label className="flex items-start gap-2 text-sm">
                    <input
                      type="radio"
                      name="lock-report-outcome"
                      value="reject_report"
                      checked={outcome === "reject_report"}
                      onChange={() => setOutcome("reject_report")}
                    />
                    <span>
                      The reported address, {selected.new_email} (the change was
                      genuine; reject the report)
                    </span>
                  </label>
                </fieldset>
                <div className="space-y-2">
                  <Label htmlFor="lock-report-note">Resolution note *</Label>
                  <Textarea
                    id="lock-report-note"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    rows={3}
                    maxLength={RESOLUTION_NOTE_MAX}
                    placeholder="How the owner's identity was confirmed…"
                  />
                </div>
              </>
            )}
          </div>
        )}
      </FormDialog>
    </div>
  );
}
