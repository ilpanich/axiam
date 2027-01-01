import api from "@/lib/api";

// ─── GDPR Art. 15 (export) / Art. 17 (erasure) — mirrors
// crates/axiam-api-rest/src/handlers/gdpr.rs exactly. ─────────────────────────

export interface QueuedResponse {
  queued: boolean;
}

export interface ScheduledResponse {
  scheduled: boolean;
}

export interface CancelledResponse {
  cancelled: boolean;
}

export const gdprService = {
  /**
   * `POST /api/v1/account/export` — enqueue an async data-export job.
   * `userId` targets another account; omit for self. Acting on another
   * account requires `gdpr:export` (enforced server-side; `is_own_resource`
   * lets self-service through without it).
   */
  requestExport: (userId?: string): Promise<QueuedResponse> =>
    api
      .post<QueuedResponse>("/api/v1/account/export", {
        user_id: userId || undefined,
      })
      .then((r) => r.data),

  /**
   * `GET /api/v1/account/export/{token}` — single-use download of the export
   * blob. `token` is the raw value from the export-ready email, never
   * discoverable from any list endpoint by design (D-13).
   */
  downloadExport: (token: string): Promise<unknown> =>
    api.get(`/api/v1/account/export/${encodeURIComponent(token)}`).then((r) => r.data),

  /**
   * `POST /api/v1/account/delete` — initiate Art. 17 erasure: disables the
   * account, revokes sessions, emails a single-use cancel link, and schedules
   * purge at +30 days. `userId` targets another account; omit for self.
   * Acting on another account requires `users:erase`.
   */
  requestErasure: (userId?: string): Promise<ScheduledResponse> =>
    api
      .post<ScheduledResponse>("/api/v1/account/delete", {
        user_id: userId || undefined,
      })
      .then((r) => r.data),

  /**
   * `GET /api/v1/auth/account/delete/cancel?token=…` — public endpoint (the
   * link mailed with the erasure confirmation); aborts a still-pending
   * deletion within its grace window.
   */
  cancelErasure: (token: string): Promise<CancelledResponse> =>
    api
      .get<CancelledResponse>("/api/v1/auth/account/delete/cancel", {
        params: { token },
      })
      .then((r) => r.data),

  // ─── GDPR Art. 7 consent (W7, X7 G8) ──────────────────────────────────

  /** `GET /api/v1/account/consents` — the caller's own consent records. */
  listConsents: (): Promise<ConsentRecord[]> =>
    api.get<ConsentRecord[]>("/api/v1/account/consents").then((r) => r.data),

  /**
   * `GET /api/v1/account/consents/oidc-client` — what the consent screen may
   * show about the client asking: its registered name, where the sign-in
   * returns to, and whether an administrator registered it.
   */
  consentClient: (
    clientId: string,
    redirectUri?: string,
  ): Promise<ConsentClient> =>
    api
      .get<ConsentClient>("/api/v1/account/consents/oidc-client", {
        params: {
          client_id: clientId,
          ...(redirectUri ? { redirect_uri: redirectUri } : {}),
        },
      })
      .then((r) => r.data),

  /**
   * `POST /api/v1/account/consents/oidc-scopes` — record consent to release
   * `address` / `phone` to one relying party, or, for a client that registered
   * itself, to let it act for the user with the whole scope set it asked for.
   *
   * Idempotent server-side, so a double-submitted consent screen consents
   * once.
   */
  grantScopeConsent: (
    clientId: string,
    scopes: string[],
    resource?: string,
  ): Promise<GrantedConsent> =>
    api
      .post<GrantedConsent>("/api/v1/account/consents/oidc-scopes", {
        client_id: clientId,
        scopes,
        ...(resource === undefined ? {} : { resource }),
      })
      .then((r) => r.data),

  /**
   * `DELETE /api/v1/account/consents/oidc-scopes/{client_id}` — withdraw.
   *
   * Art. 7(3): one call, and it takes effect on the relying party's next
   * UserInfo request with the token it already holds. For a client that
   * registered itself it also ends the refresh tokens and open grants it holds
   * from this user; an access token already issued works until it expires. A
   * failed call is to be repeated: that completes it.
   */
  withdrawScopeConsent: (clientId: string): Promise<WithdrawnConsent> =>
    api
      .delete<WithdrawnConsent>(
        `/api/v1/account/consents/oidc-scopes/${encodeURIComponent(clientId)}`,
      )
      .then((r) => r.data),
};

/** `GET /api/v1/account/consents/oidc-client`. */
export interface ConsentClient {
  client_id: string;
  name: string;
  /** Origins of registered redirect URIs: the matching one, or all of them. */
  redirect_origins: string[];
  /** `false` for a client that registered itself: nobody checked its name. */
  verified: boolean;
}

/** One row of `GET /api/v1/account/consents`. */
export interface ConsentRecord {
  consent_type: string;
  version: string;
  accepted_at: string;
  /** `false` for `terms_of_service`, which has its own erasure endpoint. */
  withdrawable: boolean;
}

export interface GrantedConsent {
  consent_type: string;
  version: string;
}

export interface WithdrawnConsent {
  withdrawn: number;
}

/**
 * Trigger a browser download of the decrypted export JSON. Kept separate
 * from the service call so tests can exercise `downloadExport` without a DOM
 * download side effect.
 */
export function saveExportBlob(data: unknown, filename = "axiam-data-export.json"): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
