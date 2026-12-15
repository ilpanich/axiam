import { describe, it, expect, beforeEach, vi } from "vitest";
import { apiMock, res } from "@/test/apiMock";

// Every service module imports the singleton axios instance from "@/lib/api".
// Mock it once here so we can assert the exact URL/method/body each service
// call emits and drive the response-mapping logic.
vi.mock("@/lib/api", () => ({ default: apiMock }));

import { unwrapList } from "@/services/_pagination";
import { userService, groupService } from "@/services/users";
import {
  orgService,
  tenantService,
  caCertService,
  orgSettingsService,
  flattenOrgSettings,
  type SecuritySettings,
} from "@/services/organizations";
import { authService } from "@/services/auth";
import { auditService } from "@/services/audit";
import { certificateService } from "@/services/certificates";
import { federationService } from "@/services/federation";
import {
  notificationRuleService,
  notificationEventLabel,
  NOTIFICATION_EVENTS,
} from "@/services/notificationRules";
import { oauth2ClientService } from "@/services/oauth2clients";
import { permissionService } from "@/services/permissions";
import { pgpService } from "@/services/pgp";
import { resourceService, resourceTypeLabel } from "@/services/resources";
import { roleService } from "@/services/roles";
import { serviceAccountService } from "@/services/serviceAccounts";
import { settingsService } from "@/services/settings";
import { webhookService } from "@/services/webhooks";

beforeEach(() => {
  vi.clearAllMocks();
});

// ─── _pagination ────────────────────────────────────────────────────────────

describe("unwrapList", () => {
  it("returns a bare array unchanged", () => {
    expect(unwrapList([1, 2, 3])).toEqual([1, 2, 3]);
  });
  it("unwraps a { items } envelope", () => {
    expect(unwrapList({ items: ["a"] })).toEqual(["a"]);
  });
  it("returns [] for a missing items field", () => {
    expect(unwrapList({})).toEqual([]);
  });
  it("returns [] for null / undefined", () => {
    expect(unwrapList(null)).toEqual([]);
    expect(unwrapList(undefined)).toEqual([]);
  });
});

// ─── users ──────────────────────────────────────────────────────────────────

describe("userService", () => {
  const dto = {
    id: "u1",
    username: "alice",
    email: "alice@x.io",
    mfa_enabled: false,
    email_verified: true,
    created_at: "t",
    updated_at: "t",
    status: "Active",
    is_locked: false,
    locked_until: null,
    failed_login_attempts: 0,
    metadata: { display_name: "Alice A" },
  };

  it("list builds offset/limit params and lifts display_name from metadata", async () => {
    apiMock.get.mockResolvedValue(
      res({ items: [dto], total: 1, offset: 0, limit: 20 })
    );
    const out = await userService.list(2, 20);
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/users?offset=20&limit=20");
    expect(out.items[0].display_name).toBe("Alice A");
  });

  it("list applies client-side search across username/email/display_name", async () => {
    const other = { ...dto, id: "u2", username: "bob", email: "bob@x.io", metadata: {} };
    apiMock.get.mockResolvedValue(
      res({ items: [dto, other], total: 2, offset: 0, limit: 20 })
    );
    const out = await userService.list(1, 20, "  ALICE ");
    expect(out.items).toHaveLength(1);
    expect(out.items[0].username).toBe("alice");
  });

  it("list without search returns the mapped page as-is", async () => {
    apiMock.get.mockResolvedValue(
      res({ items: [{ ...dto, metadata: {} }], total: 1, offset: 0, limit: 20 })
    );
    const out = await userService.list();
    expect(out.items[0].display_name).toBeUndefined();
  });

  it("get maps a single user", async () => {
    apiMock.get.mockResolvedValue(res(dto));
    const u = await userService.get("u1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/users/u1");
    expect(u.display_name).toBe("Alice A");
  });

  it("create routes display_name into metadata", async () => {
    apiMock.post.mockResolvedValue(res(dto));
    await userService.create({
      username: "alice",
      email: "a@x.io",
      password: "pw",
      display_name: "Alice A",
    });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users", {
      username: "alice",
      email: "a@x.io",
      password: "pw",
      metadata: { display_name: "Alice A" },
    });
  });

  it("create omits metadata when no display_name", async () => {
    apiMock.post.mockResolvedValue(res(dto));
    await userService.create({ username: "a", email: "a@x.io", password: "pw" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users", {
      username: "a",
      email: "a@x.io",
      password: "pw",
    });
  });

  it("update sends metadata only when display_name is defined (even empty)", async () => {
    apiMock.put.mockResolvedValue(res(dto));
    await userService.update("u1", { display_name: "", status: "Active" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/users/u1", {
      status: "Active",
      metadata: { display_name: "" },
    });
  });

  it("update without display_name omits metadata", async () => {
    apiMock.put.mockResolvedValue(res(dto));
    await userService.update("u1", { email: "new@x.io" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/users/u1", { email: "new@x.io" });
  });

  it("remove/mfa/reset/unlock hit the expected endpoints", async () => {
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.get.mockResolvedValue(res([{ method_id: "m1" }]));
    apiMock.post.mockResolvedValue(res(dto));
    await userService.remove("u1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/u1");
    const methods = await userService.listMfaMethods("u1");
    expect(methods).toEqual([{ method_id: "m1" }]);
    await userService.deleteMfaMethod("u1", "m1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/u1/mfa-methods/m1");
    await userService.resetMfa("u1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/u1/reset-mfa");
    const unlocked = await userService.unlock("u1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/u1/unlock");
    expect(unlocked.id).toBe("u1");
  });
});

describe("groupService", () => {
  it("list unwraps items", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "g1" }] }));
    expect(await groupService.list()).toEqual([{ id: "g1" }]);
  });
  it("create defaults description to empty string", async () => {
    apiMock.post.mockResolvedValue(res({ id: "g1" }));
    await groupService.create({ name: "n", description: undefined as unknown as string });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/groups", { name: "n", description: "" });
  });
  it("get/update/remove/members endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ id: "g1" }));
    await groupService.get("g1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/groups/g1");
    apiMock.put.mockResolvedValue(res({ id: "g1" }));
    await groupService.update("g1", { name: "x" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/groups/g1", { name: "x" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await groupService.remove("g1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/groups/g1");
    apiMock.get.mockResolvedValue(res({ items: [{ id: "u1", metadata: { display_name: "D" } }] }));
    const members = await groupService.listMembers("g1");
    expect(members[0].display_name).toBe("D");
    apiMock.post.mockResolvedValue(res(undefined));
    await groupService.addMember("g1", "u1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/groups/g1/members", { user_id: "u1" });
    await groupService.removeMember("g1", "u1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/groups/g1/members/u1");
  });

  it("service accounts are members too, on their own endpoints", async () => {
    // A group is a collection of principals whose roles its members inherit, and
    // a fleet of devices is exactly what you want to grant and revoke as one
    // thing. Listed on their own route rather than merged into `members`: the
    // two return different shapes, and a page saying "members" has to say which
    // rows are people.
    apiMock.get.mockResolvedValue(res({ items: [{ id: "sa1", name: "worker" }] }));
    expect(await groupService.listServiceAccountMembers("g1")).toEqual([
      { id: "sa1", name: "worker" },
    ]);
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/groups/g1/service-accounts");

    await groupService.listServiceAccountGroups("sa1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/service-accounts/sa1/groups");

    apiMock.post.mockResolvedValue(res(undefined));
    await groupService.addServiceAccountMember("g1", "sa1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/groups/g1/service-accounts", {
      service_account_id: "sa1",
    });

    apiMock.delete.mockResolvedValue(res(undefined));
    await groupService.removeServiceAccountMember("g1", "sa1");
    expect(apiMock.delete).toHaveBeenCalledWith(
      "/api/v1/groups/g1/service-accounts/sa1"
    );
  });
});

// ─── organizations / tenants / CA / settings ───────────────────────────────

describe("orgService & tenantService & caCertService & orgSettingsService", () => {
  it("orgService CRUD", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "o1" }] }));
    expect(await orgService.list()).toEqual([{ id: "o1" }]);
    apiMock.get.mockResolvedValue(res({ id: "o1" }));
    await orgService.get("o1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1");
    apiMock.post.mockResolvedValue(res({ id: "o1" }));
    await orgService.create({ name: "n", slug: "s" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/organizations", { name: "n", slug: "s" });
    apiMock.put.mockResolvedValue(res({ id: "o1" }));
    await orgService.update("o1", { name: "n2" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/organizations/o1", { name: "n2" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await orgService.remove("o1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/organizations/o1");
  });

  it("tenantService CRUD is org-scoped", async () => {
    apiMock.get.mockResolvedValue(res([{ id: "t1" }]));
    await tenantService.list("o1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants", { params: { offset: 0, limit: 200 } });
    apiMock.get.mockResolvedValue(res({ id: "t1" }));
    await tenantService.get("o1", "t1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants/t1");
    apiMock.post.mockResolvedValue(res({ id: "t1" }));
    await tenantService.create("o1", { name: "n", slug: "s" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants", { name: "n", slug: "s" });
    apiMock.put.mockResolvedValue(res({ id: "t1" }));
    await tenantService.update("o1", "t1", { status: "Suspended" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants/t1", { status: "Suspended" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await tenantService.remove("o1", "t1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants/t1");
  });

  it("caCertService list/generate/revoke", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "ca1" }] }));
    await caCertService.list("o1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1/ca-certificates", { params: { offset: 0, limit: 200 } });
    apiMock.post.mockResolvedValue(res({ id: "ca1", private_key_pem: "PK" }));
    const g = await caCertService.generate("o1", { subject: "s", key_algorithm: "Ed25519", validity_days: 365 });
    expect(g.private_key_pem).toBe("PK");
    await caCertService.revoke("o1", "ca1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/organizations/o1/ca-certificates/ca1/revoke");
  });

  it("orgSettingsService get/update", async () => {
    apiMock.get.mockResolvedValue(res({ id: "s" }));
    await orgSettingsService.get("o1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1/settings");
    apiMock.put.mockResolvedValue(res({ id: "s" }));
    await orgSettingsService.update("o1", { min_length: 8 } as never);
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/organizations/o1/settings", { min_length: 8 });
  });

  it("flattenOrgSettings maps nested policy into the flat write shape", () => {
    const nested: SecuritySettings = {
      id: "s",
      scope: "Org",
      scope_id: "o1",
      password: {
        min_length: 10,
        require_uppercase: true,
        require_lowercase: false,
        require_digits: true,
        require_symbols: false,
        password_history_count: 3,
        hibp_check_enabled: true,
      },
      mfa: { mfa_enforced: true, mfa_challenge_lifetime_secs: 120 },
      lockout: {
        max_failed_login_attempts: 4,
        lockout_duration_secs: 60,
        lockout_backoff_multiplier: 2,
        max_lockout_duration_secs: 600,
      },
      token: { access_token_lifetime_secs: 900, refresh_token_lifetime_secs: 1000 },
      email: { email_verification_required: true, email_verification_grace_period_hours: 12 },
      certificate: { default_cert_validity_days: 30, max_cert_validity_days: 90 },
      notification: { admin_notifications_enabled: false },
      opaque: {
        opaque_mode: "required",
        opaque_suite: "ristretto255_sha512",
        opaque_ksf: "scrypt",
      },
      created_at: "t",
      updated_at: "t",
    };
    const flat = flattenOrgSettings(nested);
    expect(flat.min_length).toBe(10);
    expect(flat.mfa_enforced).toBe(true);
    expect(flat.max_lockout_duration_secs).toBe(600);
    expect(flat.email_verification_grace_period_hours).toBe(12);
    expect(flat.default_cert_validity_days).toBe(30);
    expect(flat.admin_notifications_enabled).toBe(false);
    // The OPAQUE block must survive the flatten: this PUT replaces the whole
    // row, and the three fields default to `disabled` server-side when absent.
    expect(flat.opaque_mode).toBe("required");
    expect(flat.opaque_ksf).toBe("scrypt");
    // S-7b — absent on this (older-shaped) response, so the server's own
    // default: an empty list, exactly what omitting it has always stored.
    expect(flat.server_cert_allowed_names).toEqual([]);
  });

  it("carries server_cert_allowed_names through the flatten (S-7b)", () => {
    // The regression: this PUT replaces the whole row and `SetOrgSettings`
    // defaults an absent list to `[]`, so a flatten that dropped the field
    // emptied the organization's allow-list — and, through
    // `reconcile_tenant_overrides`, every tenant's — on a save of any setting.
    const flat = flattenOrgSettings({
      id: "s1",
      scope: "Org",
      scope_id: "o1",
      password: {
        min_length: 10,
        require_uppercase: true,
        require_lowercase: false,
        require_digits: true,
        require_symbols: false,
        password_history_count: 3,
        hibp_check_enabled: true,
      },
      mfa: { mfa_enforced: true, mfa_challenge_lifetime_secs: 120 },
      lockout: {
        max_failed_login_attempts: 4,
        lockout_duration_secs: 60,
        lockout_backoff_multiplier: 2,
        max_lockout_duration_secs: 600,
      },
      token: { access_token_lifetime_secs: 900, refresh_token_lifetime_secs: 1000 },
      email: { email_verification_required: true, email_verification_grace_period_hours: 12 },
      certificate: {
        default_cert_validity_days: 30,
        max_cert_validity_days: 90,
        server_cert_allowed_names: [".lakeside.internal", "10.0.0.0/8"],
      },
      notification: { admin_notifications_enabled: false },
      opaque: { opaque_mode: "disabled", opaque_suite: "ristretto255_sha512", opaque_ksf: "argon2id" },
      created_at: "t",
      updated_at: "t",
    });
    expect(flat.server_cert_allowed_names).toEqual([".lakeside.internal", "10.0.0.0/8"]);
  });
});

// ─── auth ───────────────────────────────────────────────────────────────────

describe("authService", () => {
  it("requestPasswordReset sends email + optional slugs", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    await authService.requestPasswordReset("a@x.io", "org", "ten");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/reset", {
      email: "a@x.io",
      org_slug: "org",
      tenant_slug: "ten",
    });
  });
  it("confirmPasswordReset sends tenant_id/token/new_password", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    await authService.confirmPasswordReset("tid", "tok", "pw");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/reset/confirm", {
      tenant_id: "tid",
      token: "tok",
      new_password: "pw",
    });
  });
  it("verifyEmail / resendVerification", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    await authService.verifyEmail("tid", "tok");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/verify-email", { tenant_id: "tid", token: "tok" });
    await authService.resendVerification("tid", "a@x.io");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/resend-verification", { tenant_id: "tid", email: "a@x.io" });
  });
  it("changePassword", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    await authService.changePassword("old", "new");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/password/change", {
      current_password: "old",
      new_password: "new",
    });
  });
  it("enrollMfa / confirmMfa return/send correctly", async () => {
    apiMock.post.mockResolvedValue(res({ secret_base32: "SEC", totp_uri: "otpauth://x" }));
    const enroll = await authService.enrollMfa();
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/enroll");
    expect(enroll.secret_base32).toBe("SEC");
    await authService.confirmMfa("123456");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/confirm", { totp_code: "123456" });
  });
  it("setupEnrollMfa / setupConfirmMfa carry the setup_token", async () => {
    apiMock.post.mockResolvedValue(res({ secret_base32: "S", totp_uri: "u" }));
    await authService.setupEnrollMfa("stok");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/setup/enroll", { setup_token: "stok" });
    await authService.setupConfirmMfa("stok", "000111");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/setup/confirm", {
      setup_token: "stok",
      totp_code: "000111",
    });
  });
});

// ─── audit ──────────────────────────────────────────────────────────────────

describe("auditService.list", () => {
  it("defaults offset/limit and omits empty filters", async () => {
    apiMock.get.mockResolvedValue(res({ items: [], total: 0, offset: 0, limit: 20 }));
    await auditService.list();
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/audit-logs?offset=0&limit=20");
  });
  it("widens bare YYYY-MM-DD dates to full-day UTC bounds and trims filters", async () => {
    apiMock.get.mockResolvedValue(res({ items: [], total: 0, offset: 0, limit: 20 }));
    await auditService.list({
      offset: 40,
      limit: 10,
      actor_id: " a1 ",
      action: " login ",
      resource_id: " r1 ",
      outcome: "Failure",
      from: "2026-01-01",
      to: "2026-01-31",
    });
    const url = apiMock.get.mock.calls[0][0] as string;
    expect(url).toContain("offset=40");
    expect(url).toContain("limit=10");
    expect(url).toContain("actor_id=a1");
    expect(url).toContain("action=login");
    expect(url).toContain("resource_id=r1");
    expect(url).toContain("outcome=Failure");
    expect(url).toContain("from=2026-01-01T00%3A00%3A00Z");
    expect(url).toContain("to=2026-01-31T23%3A59%3A59Z");
  });
  it("passes through already-RFC3339 from/to unchanged", async () => {
    apiMock.get.mockResolvedValue(res({ items: [], total: 0, offset: 0, limit: 20 }));
    await auditService.list({ from: "2026-01-01T05:00:00Z" });
    const url = apiMock.get.mock.calls[0][0] as string;
    expect(url).toContain("from=2026-01-01T05%3A00%3A00Z");
  });
});

// ─── certificates ─────────────────────────────────────────────────────────────

describe("certificateService", () => {
  it("list/generate/get/revoke", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "c1" }] }));
    expect(await certificateService.list()).toEqual([{ id: "c1" }]);
    apiMock.post.mockResolvedValue(res({ id: "c1", private_key_pem: "PK" }));
    const g = await certificateService.generate({
      issuer_ca_id: "ca1",
      subject: "s",
      cert_type: "User",
      key_algorithm: "Ed25519",
      validity_days: 30,
    });
    expect(g.private_key_pem).toBe("PK");
    apiMock.get.mockResolvedValue(res({ id: "c1" }));
    await certificateService.get("c1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/certificates/c1");
    apiMock.post.mockResolvedValue(res(undefined));
    await certificateService.revoke("c1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/certificates/c1/revoke");
  });

  it("lists the organization's CAs by id and keeps only the Active ones", async () => {
    // The organization's CAs are what every tenant beneath it issues under —
    // that inheritance is what makes one organization CA a usable trust anchor
    // across the estate — so this is the tenant-facing view of them.
    apiMock.get.mockResolvedValueOnce(
      res([
        { id: "ca1", status: "Active" },
        { id: "ca2", status: "Revoked" },
      ])
    );
    const cas = await certificateService.listSigningCas("o1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/organizations/o1/ca-certificates", {
      params: { offset: 0, limit: 200 },
    });
    expect(cas).toEqual([{ id: "ca1", status: "Active" }]);
  });

  it("never calls the super-admin-only organizations list", async () => {
    // The regression. This used to resolve the org id by listing every
    // organization and matching on slug, and `GET /api/v1/organizations` is
    // restricted to `super-admin`. For any tenant administrator below that role
    // the call 403'd, no CA was ever returned, and the certificates page
    // reported that the organization had none — while it plainly had one.
    apiMock.get.mockResolvedValueOnce(res([{ id: "ca1", status: "Active" }]));
    await certificateService.listSigningCas("o1");
    expect(apiMock.get).toHaveBeenCalledTimes(1);
    expect(apiMock.get).not.toHaveBeenCalledWith(
      "/api/v1/organizations",
      expect.anything()
    );
  });

  it("returns [] without a request when the session carries no organization", async () => {
    expect(await certificateService.listSigningCas(undefined)).toEqual([]);
    expect(apiMock.get).not.toHaveBeenCalled();
  });

  it("signs a CSR against the leaf endpoint and returns a plain certificate", async () => {
    // No `private_key_pem` in the response — there is nothing to reveal, since
    // the key never crossed the wire.
    apiMock.post.mockResolvedValue(res({ id: "c1", subject: "CN=device-1" }));
    const cert = await certificateService.signCsr({
      issuer_ca_id: "ca1",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nreq\n-----END CERTIFICATE REQUEST-----",
      cert_type: "Device",
      validity_days: 90,
    });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/certificates/sign-csr", {
      issuer_ca_id: "ca1",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nreq\n-----END CERTIFICATE REQUEST-----",
      cert_type: "Device",
      validity_days: 90,
    });
    expect(cert).toEqual({ id: "c1", subject: "CN=device-1" });
    expect(cert).not.toHaveProperty("private_key_pem");
  });
});

// ─── federation ───────────────────────────────────────────────────────────────

describe("federationService", () => {
  it("covers all endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "f1" }] }));
    expect(await federationService.getAll()).toEqual([{ id: "f1" }]);
    apiMock.post.mockResolvedValue(res({ id: "f1" }));
    await federationService.create({ provider: "p", protocol: "Saml", client_id: "c", client_secret: "s" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/federation-configs", expect.objectContaining({ provider: "p" }));
    apiMock.get.mockResolvedValue(res({ id: "f1" }));
    await federationService.getById("f1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/federation-configs/f1");
    apiMock.put.mockResolvedValue(res({ id: "f1" }));
    await federationService.update("f1", { enabled: false });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/federation-configs/f1", { enabled: false });
    apiMock.delete.mockResolvedValue(res(undefined));
    await federationService.remove("f1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/federation-configs/f1");
  });
});

// ─── notification rules ─────────────────────────────────────────────────────

describe("notificationRuleService & helpers", () => {
  it("notificationEventLabel resolves known ids and falls back to raw id", () => {
    expect(notificationEventLabel("login_failure")).toBe("Login failure");
    expect(notificationEventLabel("unknown_event")).toBe("unknown_event");
    expect(NOTIFICATION_EVENTS.length).toBeGreaterThan(0);
  });
  it("CRUD endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "n1" }] }));
    expect(await notificationRuleService.list()).toEqual([{ id: "n1" }]);
    apiMock.post.mockResolvedValue(res({ id: "n1" }));
    await notificationRuleService.create({ name: "n", description: "d", events: [], recipient_emails: [] });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/notification-rules", expect.objectContaining({ name: "n" }));
    apiMock.get.mockResolvedValue(res({ id: "n1" }));
    await notificationRuleService.get("n1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/notification-rules/n1");
    apiMock.put.mockResolvedValue(res({ id: "n1" }));
    await notificationRuleService.update("n1", { enabled: true });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/notification-rules/n1", { enabled: true });
    apiMock.delete.mockResolvedValue(res(undefined));
    await notificationRuleService.remove("n1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/notification-rules/n1");
  });
});

// ─── oauth2 clients ───────────────────────────────────────────────────────────

describe("oauth2ClientService", () => {
  it("CRUD endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "oc1" }] }));
    expect(await oauth2ClientService.list()).toEqual([{ id: "oc1" }]);
    apiMock.post.mockResolvedValue(res({ id: "oc1", client_secret: "sec" }));
    const c = await oauth2ClientService.create({ name: "n", redirect_uris: [], grant_types: [] });
    expect(c.client_secret).toBe("sec");
    apiMock.get.mockResolvedValue(res({ id: "oc1" }));
    await oauth2ClientService.get("oc1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/oauth2-clients/oc1");
    apiMock.put.mockResolvedValue(res({ id: "oc1" }));
    await oauth2ClientService.update("oc1", { name: "x" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/oauth2-clients/oc1", { name: "x" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await oauth2ClientService.remove("oc1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/oauth2-clients/oc1");
  });
});

// ─── permissions ────────────────────────────────────────────────────────────

describe("permissionService", () => {
  it("CRUD endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "p1" }] }));
    expect(await permissionService.list()).toEqual([{ id: "p1" }]);
    apiMock.get.mockResolvedValue(res({ id: "p1" }));
    await permissionService.get("p1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/permissions/p1");
    apiMock.post.mockResolvedValue(res({ id: "p1" }));
    await permissionService.create({ action: "read", description: "d" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/permissions", { action: "read", description: "d" });
    apiMock.put.mockResolvedValue(res({ id: "p1" }));
    await permissionService.update("p1", { description: "d2" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/permissions/p1", { description: "d2" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await permissionService.remove("p1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/permissions/p1");
  });
});

// ─── pgp ────────────────────────────────────────────────────────────────────

describe("pgpService", () => {
  it("list/generate/get/revoke/encrypt/signAuditBatch", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "k1" }] }));
    expect(await pgpService.list()).toEqual([{ id: "k1" }]);
    apiMock.post.mockResolvedValue(res({ id: "k1", private_key_armored: "PRIV" }));
    const gen = await pgpService.generate({ name: "n", email: "e@x.io", purpose: "Export", algorithm: "Ed25519" });
    expect(gen.private_key_armored).toBe("PRIV");
    apiMock.get.mockResolvedValue(res({ id: "k1" }));
    await pgpService.get("k1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/pgp-keys/k1");
    apiMock.post.mockResolvedValue(res(undefined));
    await pgpService.revoke("k1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/pgp-keys/k1/revoke");
    apiMock.post.mockResolvedValue(res({ recipient_key_id: "k1", ciphertext_armored: "CT" }));
    const enc = await pgpService.encrypt("k1", { data_base64: "ZGF0YQ==" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/pgp-keys/k1/encrypt", { data_base64: "ZGF0YQ==" });
    expect(enc.ciphertext_armored).toBe("CT");
    apiMock.post.mockResolvedValue(res({ batch_id: "b1", entry_ids: ["e1"] }));
    const sig = await pgpService.signAuditBatch({ entry_ids: ["e1"] });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/pgp-keys/sign-audit-batch", { entry_ids: ["e1"] });
    expect(sig.batch_id).toBe("b1");
  });
});

// ─── resources ────────────────────────────────────────────────────────────────

describe("resourceService & resourceTypeLabel", () => {
  it("resourceTypeLabel humanizes iot_device and passes others through", () => {
    expect(resourceTypeLabel("iot_device")).toBe("IoT Device");
    expect(resourceTypeLabel("api")).toBe("api");
  });
  it("create folds description into metadata", async () => {
    apiMock.post.mockResolvedValue(res({ id: "r1" }));
    await resourceService.create({ name: "n", resource_type: "api", description: "d" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/resources", {
      name: "n",
      resource_type: "api",
      metadata: { description: "d" },
    });
  });
  it("create without description omits metadata", async () => {
    apiMock.post.mockResolvedValue(res({ id: "r1" }));
    await resourceService.create({ name: "n", resource_type: "api" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/resources", { name: "n", resource_type: "api" });
  });
  it("update supports clearing parent via null and folding description", async () => {
    apiMock.put.mockResolvedValue(res({ id: "r1" }));
    await resourceService.update("r1", { parent_id: null, description: "" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/resources/r1", {
      parent_id: null,
      metadata: { description: "" },
    });
  });
  it("list/get/remove/listChildren", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "r1" }] }));
    expect(await resourceService.list()).toEqual([{ id: "r1" }]);
    apiMock.get.mockResolvedValue(res({ id: "r1" }));
    await resourceService.get("r1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/resources/r1");
    apiMock.delete.mockResolvedValue(res(undefined));
    await resourceService.remove("r1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/resources/r1");
    apiMock.get.mockResolvedValue(res([{ id: "r2" }]));
    expect(await resourceService.listChildren("r1")).toEqual([{ id: "r2" }]);
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/resources/r1/children", { params: { offset: 0, limit: 200 } });
  });
});

// ─── roles ──────────────────────────────────────────────────────────────────

describe("roleService", () => {
  it("core CRUD", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "r1" }] }));
    expect(await roleService.list()).toEqual([{ id: "r1" }]);
    apiMock.get.mockResolvedValue(res({ id: "r1" }));
    await roleService.get("r1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/roles/r1");
    apiMock.post.mockResolvedValue(res({ id: "r1" }));
    await roleService.create({ name: "n", description: "" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles", { name: "n", description: "" });
    apiMock.put.mockResolvedValue(res({ id: "r1" }));
    await roleService.update("r1", { name: "x" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/roles/r1", { name: "x" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await roleService.remove("r1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1");
  });
  it("permission grants", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ permission: { id: "p1" }, scope_ids: [] }] }));
    expect(await roleService.listPermissions("r1")).toHaveLength(1);
    apiMock.post.mockResolvedValue(res(undefined));
    await roleService.grantPermission("r1", "p1");
    // B1: `effect` is always sent, and defaults to allow -- which is exactly
    // what an unqualified grant has always meant.
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/permissions", {
      permission_id: "p1",
      effect: "allow",
      // C4: empty is the wildcard the server already defaults to.
      scope_ids: [],
    });
    apiMock.post.mockClear();
    await roleService.grantPermission("r1", "p1", "deny");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/permissions", {
      permission_id: "p1",
      effect: "deny",
      scope_ids: [],
    });
    apiMock.post.mockClear();
    await roleService.grantPermission("r1", "p1", "allow", ["s1", "s2"]);
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/permissions", {
      permission_id: "p1",
      effect: "allow",
      scope_ids: ["s1", "s2"],
    });
    apiMock.delete.mockResolvedValue(res(undefined));
    await roleService.revokePermission("r1", "p1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/permissions/p1");
  });
  it("user & group assignment", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "u1", metadata: {} }] }));
    await roleService.listUsers("r1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/roles/r1/users", { params: { offset: 0, limit: 200 } });
    apiMock.post.mockResolvedValue(res(undefined));
    await roleService.assignToUser("r1", "u1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/users", { user_id: "u1" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await roleService.unassignFromUser("r1", "u1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {});
    apiMock.get.mockResolvedValue(res({ items: [{ id: "g1" }] }));
    await roleService.listGroups("r1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/roles/r1/groups", { params: { offset: 0, limit: 200 } });
    await roleService.listByGroup("g1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/groups/g1/roles", { params: { offset: 0, limit: 200 } });
    await roleService.listByUser("u1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/users/u1/roles", { params: { offset: 0, limit: 200 } });
    await roleService.assignToGroup("r1", "g1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/groups", { group_id: "g1" });
    await roleService.unassignFromGroup("r1", "g1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {});
  });

  it("service-account assignment, in both directions", async () => {
    // A service account is a principal like any other — the engine has always
    // applied RBAC to it identically — but nothing could create the grant, so a
    // machine identity could authenticate and then do nothing at all.
    apiMock.get.mockResolvedValue(res({ items: [{ service_account: { id: "sa1" }, resource_id: null }] }));
    await roleService.listServiceAccounts("r1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/roles/r1/service-accounts", {
      params: { offset: 0, limit: 200 },
    });

    await roleService.listByServiceAccount("sa1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/service-accounts/sa1/roles", {
      params: { offset: 0, limit: 200 },
    });

    apiMock.post.mockResolvedValue(res(undefined));
    await roleService.assignToServiceAccount("r1", "sa1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/service-accounts", {
      service_account_id: "sa1",
    });

    apiMock.delete.mockResolvedValue(res(undefined));
    await roleService.unassignFromServiceAccount("r1", "sa1");
    expect(apiMock.delete).toHaveBeenCalledWith(
      "/api/v1/roles/r1/service-accounts/sa1",
      {}
    );
  });

  it("sends the resource scope for a service-account grant, and only when scoped", async () => {
    // Omitting the param is what removes the GLOBAL grant. Sending an empty one
    // would match neither it nor a scoped assignment, so a revoke button next to
    // a scoped grant would answer 204 having removed nothing.
    apiMock.post.mockResolvedValue(res(undefined));
    apiMock.delete.mockResolvedValue(res(undefined));

    await roleService.assignToServiceAccount("r1", "sa1", "res1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/service-accounts", {
      service_account_id: "sa1",
      resource_id: "res1",
    });

    await roleService.unassignFromServiceAccount("r1", "sa1", "res1");
    expect(apiMock.delete).toHaveBeenCalledWith(
      "/api/v1/roles/r1/service-accounts/sa1",
      { params: { resource_id: "res1" } }
    );
  });

  it("carries the resource scope on assign and unassign", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    apiMock.delete.mockResolvedValue(res(undefined));

    await roleService.assignToUser("r1", "u1", "res1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/users", {
      user_id: "u1",
      resource_id: "res1",
    });
    await roleService.assignToGroup("r1", "g1", "res1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/groups", {
      group_id: "g1",
      resource_id: "res1",
    });

    // The scope has to reach the revoke too: without it the server matches the
    // null-scope edge, so a scoped grant survives a 204.
    await roleService.unassignFromUser("r1", "u1", "res1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {
      params: { resource_id: "res1" },
    });
    await roleService.unassignFromGroup("r1", "g1", "res1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {
      params: { resource_id: "res1" },
    });
  });

  it("treats an empty scope as a global assignment, not an empty filter", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    apiMock.delete.mockResolvedValue(res(undefined));

    // "" is what the scope picker holds when the admin leaves it on Global.
    await roleService.assignToUser("r1", "u1", "");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/users", {
      user_id: "u1",
    });
    await roleService.unassignFromUser("r1", "u1", null);
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {});
  });
});

// ─── service accounts ───────────────────────────────────────────────────────

describe("serviceAccountService", () => {
  it("covers all endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "sa1" }] }));
    expect(await serviceAccountService.getAll()).toEqual([{ id: "sa1" }]);
    apiMock.post.mockResolvedValue(res({ id: "sa1", client_secret: "sec" }));
    const created = await serviceAccountService.create({ name: "n" });
    expect(created.client_secret).toBe("sec");
    apiMock.get.mockResolvedValue(res({ id: "sa1" }));
    await serviceAccountService.getById("sa1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/service-accounts/sa1");
    apiMock.put.mockResolvedValue(res({ id: "sa1" }));
    await serviceAccountService.update("sa1", { status: "Inactive" });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/service-accounts/sa1", { status: "Inactive" });
    apiMock.delete.mockResolvedValue(res(undefined));
    await serviceAccountService.remove("sa1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/service-accounts/sa1");
    apiMock.post.mockResolvedValue(res({ client_secret: "new" }));
    const rot = await serviceAccountService.rotateSecret("sa1");
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/service-accounts/sa1/rotate-secret");
    expect(rot.client_secret).toBe("new");
  });
});

// ─── settings ───────────────────────────────────────────────────────────────

describe("settingsService", () => {
  it("getSettings / updateSettings", async () => {
    apiMock.get.mockResolvedValue(res({ id: "s" }));
    await settingsService.getSettings();
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/settings");
    apiMock.put.mockResolvedValue(res({ id: "s" }));
    await settingsService.updateSettings({ min_length: 12 });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/settings", { min_length: 12 });
  });
});

// ─── webhooks ───────────────────────────────────────────────────────────────

describe("webhookService", () => {
  it("covers all endpoints", async () => {
    apiMock.get.mockResolvedValue(res({ items: [{ id: "w1" }] }));
    expect(await webhookService.list()).toEqual([{ id: "w1" }]);
    apiMock.post.mockResolvedValue(res({ id: "w1" }));
    await webhookService.create({ url: "https://x", events: ["user.created"], secret: "s" });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/webhooks", expect.objectContaining({ url: "https://x" }));
    apiMock.get.mockResolvedValue(res({ id: "w1" }));
    await webhookService.get("w1");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/webhooks/w1");
    apiMock.put.mockResolvedValue(res({ id: "w1" }));
    await webhookService.update("w1", { enabled: false });
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/webhooks/w1", { enabled: false });
    apiMock.delete.mockResolvedValue(res(undefined));
    await webhookService.remove("w1");
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/webhooks/w1");
  });
});
