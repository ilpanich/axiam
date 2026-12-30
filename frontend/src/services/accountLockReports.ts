import api from "@/lib/api";

/**
 * Account-lock reports (O-7).
 *
 * When an account's email address changes, the previous address is sent a
 * notice with a "this wasn't me" link. Following it locks the account, puts the
 * previous address back and files a report here. A reviewer holding
 * `users:review_lock_reports` checks the person out of band and unlocks the
 * account, choosing where the password-reset mail goes: the previous address
 * (`restore_previous`) or the reported new one (`reject_report`).
 *
 * Source of truth: `crates/axiam-api-rest/src/handlers/account_lock_reports.rs`
 * and `sdks/openapi.json`.
 */

/** The permission every route of this page requires. */
export const REVIEW_LOCK_REPORTS_PERMISSION = "users:review_lock_reports";

/** The list endpoint, for `usePaginatedList`. */
export const ACCOUNT_LOCK_REPORTS_PATH = "/api/v1/account-lock-reports";

export type AccountLockReportStatus = "open" | "resolved";

/**
 * Where the unlock's password-reset mail goes (O-7b). The reviewer chooses,
 * having confirmed the person out of band, never through either mailbox.
 *
 * - `restore_previous`: the account goes (or stays) on `old_email`, the
 *   address that reported the change. Refused (409) while that address
 *   belongs to another account.
 * - `reject_report`: the change was genuine; the account goes back on
 *   `new_email`, marked verified.
 */
export type UnlockOutcome = "restore_previous" | "reject_report";

/** One address change recorded on a report. `old_email` was verified: a change
 * away from an unverified address is not recorded. */
export interface AddressChange {
  changed_at: string;
  old_email: string;
  new_email: string;
}

export interface AccountLockReport {
  id: string;
  tenant_id: string;
  user_id: string;
  change_id: string;
  /** The account's status before the lock, which an unlock returns it to.
   * Absent on an older server and on a report filed before it was recorded. */
  previous_status?: string | null;
  /** The address changes of the seven days before the report, oldest first.
   * Absent on an older server, empty on a report filed before it was recorded. */
  address_history?: AddressChange[];
  old_email: string;
  new_email: string;
  changed_at: string;
  reported_at: string;
  status: AccountLockReportStatus;
  resolved_at: string | null;
  resolved_by: string | null;
  resolution_note: string | null;
  /** Whether the lock put the account back on `old_email`. `false` when that
   * address already belonged to another account: the account then stayed on
   * `current_email`, which the lock marked unverified. */
  previous_address_restored: boolean;
  /** The account's address once the lock was done. */
  current_email: string | null;
  /** The lock could not finish its credential wipe or session revocation; the
   * unlock completes it before anything else. */
  lock_incomplete: boolean;
  /** The reviewer's choice, once resolved. */
  outcome: UnlockOutcome | null;
}

export interface UnlockResponse {
  report: AccountLockReport;
  account_status: string;
  password_reset_sent: boolean;
}

/** Longest resolution note the server accepts. */
export const RESOLUTION_NOTE_MAX = 2000;

export const accountLockReportService = {
  get: (id: string): Promise<AccountLockReport> =>
    api
      .get<AccountLockReport>(`${ACCOUNT_LOCK_REPORTS_PATH}/${id}`)
      .then((r) => r.data),

  unlock: (
    id: string,
    outcome: UnlockOutcome,
    resolutionNote: string,
  ): Promise<UnlockResponse> =>
    api
      .post<UnlockResponse>(`${ACCOUNT_LOCK_REPORTS_PATH}/${id}/unlock`, {
        outcome,
        resolution_note: resolutionNote,
      })
      .then((r) => r.data),

  /**
   * The public "this wasn't me" action behind the notice link. The server
   * answers the same `{ received: true }` whatever the link was worth, so the
   * page cannot (and does not try to) tell the visitor more.
   */
  reportEmailChange: (
    tenantId: string,
    changeId: string,
    token: string,
  ): Promise<void> =>
    api
      .post("/api/v1/auth/email-change/report", {
        tenant_id: tenantId,
        change_id: changeId,
        token,
      })
      .then(() => undefined),
};
