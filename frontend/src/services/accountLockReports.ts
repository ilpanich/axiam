import api from "@/lib/api";

/**
 * Account-lock reports (O-7).
 *
 * When an account's email address changes, the previous address is sent a
 * notice with a "this wasn't me" link. Following it locks the account, puts the
 * previous address back and files a report here. A reviewer holding
 * `users:review_lock_reports` decides whether the request is genuine and, if
 * so, unlocks the account: the stored password is replaced and a reset mail
 * goes to the restored address.
 *
 * Source of truth: `crates/axiam-api-rest/src/handlers/account_lock_reports.rs`
 * and `sdks/openapi.json`.
 */

/** The permission every route of this page requires. */
export const REVIEW_LOCK_REPORTS_PERMISSION = "users:review_lock_reports";

/** The list endpoint, for `usePaginatedList`. */
export const ACCOUNT_LOCK_REPORTS_PATH = "/api/v1/account-lock-reports";

export type AccountLockReportStatus = "open" | "resolved";

export interface AccountLockReport {
  id: string;
  tenant_id: string;
  user_id: string;
  change_id: string;
  old_email: string;
  new_email: string;
  changed_at: string;
  reported_at: string;
  status: AccountLockReportStatus;
  resolved_at: string | null;
  resolved_by: string | null;
  resolution_note: string | null;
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

  unlock: (id: string, resolutionNote: string): Promise<UnlockResponse> =>
    api
      .post<UnlockResponse>(`${ACCOUNT_LOCK_REPORTS_PATH}/${id}/unlock`, {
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
