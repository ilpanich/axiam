import api from "@/lib/api";
import { unwrapList } from "@/services/_pagination";
import type { OpaqueEnrollment } from "@/services/opaque";
import type { ServiceAccount } from "@/services/serviceAccounts";

// ─── Domain Models ────────────────────────────────────────────────────────────

export interface User {
  id: string;
  username: string;
  email: string;
  display_name?: string;
  mfa_enabled: boolean;
  email_verified: boolean;
  created_at: string;
  updated_at: string;
  /** Backend `UserStatus` enum, serialized PascalCase ("Active", "Inactive", …). */
  status: string;
  /** Raw backend metadata; `display_name` is routed through this column. */
  metadata?: Record<string, unknown>;
  is_locked: boolean;
  locked_until: string | null;
  failed_login_attempts: number;
}

/** Backend `UserResponse` shape (no `display_name` column; it lives in `metadata`). */
interface UserResponseDto extends Omit<User, "display_name"> {
  metadata?: Record<string, unknown>;
}

/**
 * Lift `display_name` out of the backend `metadata` blob into a top-level field
 * so the UI can keep reading `user.display_name` unchanged.
 */
function mapUserFromApi(u: UserResponseDto): User {
  const displayName = u.metadata?.display_name;
  return {
    ...u,
    display_name: typeof displayName === "string" ? displayName : undefined,
  };
}

/**
 * One registered MFA method, as `GET /users/{id}/mfa-methods` returns it.
 *
 * The identifier is `method_id` — `"totp"` for the TOTP authenticator, the
 * credential UUID for a passkey or security key — and it is what the DELETE
 * path takes. An earlier revision of this type called it `id`, which the
 * server never sends, so every removal went to `.../mfa-methods/undefined`.
 */
export interface MfaMethod {
  method_id: string;
  method_type: "Totp" | "Passkey" | "SecurityKey";
  name: string;
  created_at: string;
  last_used_at?: string | null;
  /**
   * The signature algorithm of a passkey or security key (`ES256`, `EdDSA`,
   * `RS256`, …; an open set). Absent for TOTP, and until the server has read it.
   */
  algorithm?: string;
}

/**
 * T-254 — the badge an operator reads on a session, derived server-side from
 * the two counters below so the UI cannot disagree with the API about what a
 * session saw.
 *
 * - `none` — no refresh token of this session was ever presented after
 *   rotation.
 * - `fapi_grace_retry` — every replay was accepted under the FAPI 2.0
 *   §5.3.2.1-9 grace window. Informational: this is the retry the window
 *   exists for, and only a `fapi2` client has one.
 * - `refused` — at least one replay was refused. A rotated token was presented
 *   with no window to accept it in, which is nothing a conformant client does.
 */
export type RefreshReplayVerdict = "none" | "fapi_grace_retry" | "refused";

/** Backend `SessionResponse` — one of a user's sessions. Carries no token. */
export interface UserSession {
  id: string;
  created_at: string;
  expires_at: string;
  /** When the end user actually authenticated, which is not `created_at` on a
   *  session produced by refresh rotation. */
  authenticated_at: string;
  /** RFC 8176 method references for that authentication. */
  amr: string[];
  ip_address: string | null;
  user_agent: string | null;
  refresh_replay_verdict: RefreshReplayVerdict;
  refresh_replay_at: string | null;
  refresh_replay_grace_accepted: number;
  refresh_replay_refused: number;
}

export interface PaginatedUsers {
  items: User[];
  total: number;
  offset: number;
  limit: number;
}

// ─── Request payloads ─────────────────────────────────────────────────────────

export interface CreateUserPayload {
  username: string;
  email: string;
  password: string;
  /** UI-only convenience; routed into `metadata.display_name` by the service. */
  display_name?: string;
  /**
   * A client-built OPAQUE registration record for the password above.
   *
   * User creation is one of the four moments a plaintext password legitimately
   * exists on a client, and therefore one of the four places a record can be
   * built. Omitting it is accepted under `disabled` and `optional` and
   * **refused** under `required` — an account created with no record there is
   * an account that cannot authenticate at all, which the server rejects at
   * creation rather than letting the operator discover later.
   */
  opaque?: OpaqueEnrollment;
}

export interface UpdateUserPayload {
  email?: string;
  /**
   * Step-up (SB-08): required by the server when a user changes their OWN
   * email address, as `change_password` requires it. An administrator editing
   * another user sends none.
   */
  current_password?: string;
  /** UI-only convenience; routed into `metadata.display_name` by the service. */
  display_name?: string;
  /** Backend `UserStatus`, e.g. "Active" / "Inactive". */
  status?: string;
}

// ─── Group models ─────────────────────────────────────────────────────────────

export interface Group {
  id: string;
  name: string;
  description?: string;
  created_at: string;
}

export interface CreateGroupPayload {
  name: string;
  /** Backend `CreateGroupRequest.description` is a required String. */
  description: string;
}

export type UpdateGroupPayload = Partial<CreateGroupPayload>;

// ─── Users service ────────────────────────────────────────────────────────────

export const userService = {
  /**
   * List users. The backend paginates via `offset`/`limit` (Pagination is
   * `#[serde(default)]` offset/limit) and performs NO server-side search,
   * so `search` is applied client-side to the returned page rather than
   * sent as an unsupported query param.
   */
  list: (page = 1, perPage = 20, search = ""): Promise<PaginatedUsers> => {
    const params = new URLSearchParams({
      offset: String((page - 1) * perPage),
      limit: String(perPage),
    });
    return api
      .get<{ items: UserResponseDto[]; total: number; offset: number; limit: number }>(
        `/api/v1/users?${params.toString()}`
      )
      .then((r) => {
        const mapped: PaginatedUsers = {
          ...r.data,
          items: r.data.items.map(mapUserFromApi),
        };
        const term = search.trim().toLowerCase();
        if (!term) return mapped;
        const items = mapped.items.filter(
          (u) =>
            u.username.toLowerCase().includes(term) ||
            u.email.toLowerCase().includes(term) ||
            (u.display_name?.toLowerCase().includes(term) ?? false)
        );
        return { ...mapped, items };
      });
  },

  get: (userId: string): Promise<User> =>
    api
      .get<UserResponseDto>(`/api/v1/users/${userId}`)
      .then((r) => mapUserFromApi(r.data)),

  create: (payload: CreateUserPayload): Promise<User> => {
    const { display_name, ...rest } = payload;
    // `opaque` stays in `rest` — it is a real request field, not a UI-only one.
    const body = {
      ...rest,
      ...(display_name ? { metadata: { display_name } } : {}),
    };
    return api
      .post<UserResponseDto>("/api/v1/users", body)
      .then((r) => mapUserFromApi(r.data));
  },

  update: (userId: string, payload: UpdateUserPayload): Promise<User> => {
    const { display_name, ...rest } = payload;
    const body = {
      ...rest,
      ...(display_name !== undefined ? { metadata: { display_name } } : {}),
    };
    return api
      .put<UserResponseDto>(`/api/v1/users/${userId}`, body)
      .then((r) => mapUserFromApi(r.data));
  },

  remove: (userId: string): Promise<void> =>
    api.delete(`/api/v1/users/${userId}`).then(() => undefined),

  listMfaMethods: (userId: string): Promise<MfaMethod[]> =>
    api
      .get<MfaMethod[] | { items: MfaMethod[] }>(`/api/v1/users/${userId}/mfa-methods`)
      .then((r) => unwrapList(r.data)),

  /**
   * `currentPassword` is the step-up (SB-08) the server requires when the
   * caller removes a factor from their OWN account; an administrator acting on
   * another user sends none.
   */
  deleteMfaMethod: (userId: string, methodId: string, currentPassword?: string): Promise<void> =>
    (currentPassword
      ? api.delete(`/api/v1/users/${userId}/mfa-methods/${methodId}`, {
          data: { current_password: currentPassword },
        })
      : api.delete(`/api/v1/users/${userId}/mfa-methods/${methodId}`)
    ).then(() => undefined),

  /** `currentPassword`: as for {@link userService.deleteMfaMethod}. */
  resetMfa: (userId: string, currentPassword?: string): Promise<void> =>
    (currentPassword
      ? api.post(`/api/v1/users/${userId}/reset-mfa`, { current_password: currentPassword })
      : api.post(`/api/v1/users/${userId}/reset-mfa`)
    ).then(() => undefined),

  /**
   * T-254 — the sessions a user holds, newest first, each carrying the
   * refresh-replay marker. Read-only; ending a session is a different surface.
   */
  listSessions: (userId: string): Promise<UserSession[]> =>
    api
      .get<UserSession[] | { items: UserSession[] }>(`/api/v1/users/${userId}/sessions`)
      .then((r) => unwrapList(r.data)),

  unlock: (userId: string): Promise<User> =>
    api
      .post<UserResponseDto>(`/api/v1/users/${userId}/unlock`)
      .then((r) => mapUserFromApi(r.data)),
};

// ─── Groups service ───────────────────────────────────────────────────────────

export const groupService = {
  list: (): Promise<Group[]> =>
    api
      .get<Group[] | { items: Group[] }>("/api/v1/groups")
      .then((r) => unwrapList(r.data)),

  get: (groupId: string): Promise<Group> =>
    api.get<Group>(`/api/v1/groups/${groupId}`).then((r) => r.data),

  create: (payload: CreateGroupPayload): Promise<Group> =>
    api
      .post<Group>("/api/v1/groups", {
        ...payload,
        // Backend requires a String; never send undefined/null.
        description: payload.description ?? "",
      })
      .then((r) => r.data),

  update: (groupId: string, payload: UpdateGroupPayload): Promise<Group> =>
    api
      .put<Group>(`/api/v1/groups/${groupId}`, payload)
      .then((r) => r.data),

  remove: (groupId: string): Promise<void> =>
    api.delete(`/api/v1/groups/${groupId}`).then(() => undefined),

  listMembers: (groupId: string): Promise<User[]> =>
    api
      .get<UserResponseDto[] | { items: UserResponseDto[] }>(
        `/api/v1/groups/${groupId}/members`
      )
      .then((r) => unwrapList(r.data).map(mapUserFromApi)),

  addMember: (groupId: string, userId: string): Promise<void> =>
    api
      .post(`/api/v1/groups/${groupId}/members`, { user_id: userId })
      .then(() => undefined),

  removeMember: (groupId: string, userId: string): Promise<void> =>
    api
      .delete(`/api/v1/groups/${groupId}/members/${userId}`)
      .then(() => undefined),

  // ─── Service-account membership ───────────────────────────────────────────
  //
  // A group is a collection of principals whose roles its members inherit, and
  // a machine identity needs that inheritance for the same reason a person
  // does: so a fleet of devices is granted and revoked as one thing rather than
  // one grant per device.

  listServiceAccountMembers: (groupId: string): Promise<ServiceAccount[]> =>
    api
      .get<ServiceAccount[] | { items: ServiceAccount[] }>(
        `/api/v1/groups/${groupId}/service-accounts`
      )
      .then((r) => unwrapList(r.data)),

  addServiceAccountMember: (
    groupId: string,
    serviceAccountId: string
  ): Promise<void> =>
    api
      .post(`/api/v1/groups/${groupId}/service-accounts`, {
        service_account_id: serviceAccountId,
      })
      .then(() => undefined),

  removeServiceAccountMember: (
    groupId: string,
    serviceAccountId: string
  ): Promise<void> =>
    api
      .delete(`/api/v1/groups/${groupId}/service-accounts/${serviceAccountId}`)
      .then(() => undefined),

  /** The groups a service account belongs to. */
  listServiceAccountGroups: (serviceAccountId: string): Promise<Group[]> =>
    api
      .get<Group[] | { items: Group[] }>(
        `/api/v1/service-accounts/${serviceAccountId}/groups`
      )
      .then((r) => unwrapList(r.data)),
};
