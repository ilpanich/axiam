import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { TenantSecurityOverridePanel } from "./SecurityOverridePanel";
import { SETTING_EFFECT } from "@/pages/settings/policyText";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore, type AuthUser } from "@/stores/auth";
import { fullStoredOverride } from "@/test/tenantOverride";

const admin: AuthUser = {
  id: "u1",
  username: "admin",
  email: "admin@example.com",
  permissions: ["settings:get", "settings:update"],
  tenant_id: "t1",
};

/** The merged view `GET /api/v1/settings` returns. */
const effective = {
  id: "s1",
  scope: "Tenant",
  scope_id: "t1",
  password: {
    min_length: 12,
    require_uppercase: true,
    require_lowercase: true,
    require_digits: true,
    require_symbols: false,
    password_history_count: 5,
    hibp_check_enabled: true,
  },
  mfa: { mfa_enforced: false, mfa_challenge_lifetime_secs: 300 },
  lockout: {
    max_failed_login_attempts: 5,
    lockout_duration_secs: 300,
    lockout_backoff_multiplier: 2,
    max_lockout_duration_secs: 3600,
  },
  token: {
    access_token_lifetime_secs: 900,
    refresh_token_lifetime_secs: 2_592_000,
  },
  email: {
    email_verification_required: true,
    email_verification_grace_period_hours: 24,
  },
  certificate: { default_cert_validity_days: 365, max_cert_validity_days: 730 },
  notification: { admin_notifications_enabled: true },
  opaque: {
    opaque_mode: "disabled",
    opaque_suite: "ristretto255_sha512",
    opaque_ksf: "argon2id",
  },
  privacy: { deletion_grace_period_days: 30 },
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
};

/** Route GETs by URL: the panel reads both the override and the merged view. */
function mockGets(override: unknown | { notFound: true }) {
  apiMock.get.mockImplementation((url: string) => {
    if (url === "/api/v1/settings") return res(effective);
    if (url === "/api/v1/tenants/t1/settings") {
      if (override && (override as { notFound?: true }).notFound) {
        return Promise.reject({ response: { status: 404 } });
      }
      return res(override);
    }
    return res({});
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: admin,
    isAuthenticated: true,
    isInitializing: false,
  });
});

describe("TenantSecurityOverridePanel", () => {
  it("shows every group un-overridden when the tenant inherits everything", async () => {
    mockGets({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    for (const name of [
      /Override password policy/,
      /Override multi-factor authentication/,
      /Override account lockout/,
      /Override token lifetimes/,
      /Override email verification/,
      /Override certificate validity/,
      /Override admin notifications/,
      /Override OPAQUE policy/,
      /Override the pending-deletion window/,
    ]) {
      expect(await screen.findByRole("checkbox", { name })).not.toBeChecked();
    }
    // Nothing to clear when nothing is overridden.
    expect(
      screen.queryByRole("button", { name: /Clear All/ })
    ).not.toBeInTheDocument();
  });

  it("sends only the groups the operator checked", async () => {
    mockGets({ notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    );
    const minLength = screen.getByLabelText("Minimum length");
    await userEvent.clear(minLength);
    await userEvent.type(minLength, "16");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        min_length: 16,
        require_uppercase: true,
        require_lowercase: true,
        require_digits: true,
        require_symbols: false,
        password_history_count: 5,
        hibp_check_enabled: true,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
    // No MFA, lockout, token, certificate, OPAQUE or privacy keys anywhere: an
    // absent field inherits, which is the entire point of the endpoint.
    const sent = apiMock.put.mock.calls[0][1] as Record<string, unknown>;
    expect(sent).not.toHaveProperty("mfa_enforced");
    expect(sent).not.toHaveProperty("opaque_mode");
    expect(sent).not.toHaveProperty("deletion_grace_period_days");
  });

  it("seeds each group's fields from the effective settings", async () => {
    // An un-overridden group opens showing what the tenant currently gets,
    // rather than a default that would silently loosen something on save.
    mockGets({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override account lockout/ })
    );
    expect(screen.getByLabelText("Failed attempts before lockout")).toHaveValue(
      5
    );
    expect(screen.getByLabelText("Lockout duration (seconds)")).toHaveValue(300);
  });

  it("seeds the group checkboxes from what the tenant already overrides", async () => {
    mockGets({ opaque_mode: "optional", deletion_grace_period_days: 7 });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    expect(
      await screen.findByRole("checkbox", { name: /Override OPAQUE policy/ })
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", {
        name: /Override the pending-deletion window/,
      })
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", { name: /Override password policy/ })
    ).not.toBeChecked();
  });

  it("offers OPAQUE and the pending-deletion window, which the page never had", async () => {
    // The two the tenant page was missing outright: OPAQUE was reachable only
    // from /settings, and the erasure window was hard-coded server-side.
    mockGets({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override OPAQUE policy/ })
    );
    expect(screen.getByLabelText("Mode")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/Tighten-only/);

    await userEvent.click(
      screen.getByRole("checkbox", {
        name: /Override the pending-deletion window/,
      })
    );
    expect(
      screen.getByLabelText("Pending-deletion window (days)")
    ).toHaveValue(30);
  });

  it("surfaces the server's refusal of a loosening override", async () => {
    mockGets({ notFound: true });
    apiMock.put.mockRejectedValue({
      response: {
        status: 400,
        data: {
          message:
            "Tenant override violates org baseline: min_length: tenant value 8 is less restrictive than org baseline 12",
        },
      },
    });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    );
    const minLength = screen.getByLabelText("Minimum length");
    await userEvent.clear(minLength);
    await userEvent.type(minLength, "8");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /less restrictive than org baseline/
    );
  });

  it("words a 409 that lost to a directory enable as changed elsewhere — reload", async () => {
    mockGets({ notFound: true });
    apiMock.put.mockRejectedValue({
      response: { status: 409, data: { error: "conflict", message: "the tenant's directory or its opaque_mode changed since this request read them; reload and retry" } },
    });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Changed by someone else — reload and try again."
    );
  });

  it("clears every override back to the baseline", async () => {
    mockGets({ min_length: 16 });
    apiMock.delete.mockResolvedValue(res(undefined));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("button", { name: /Clear All/ })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(
      within(confirm).getByRole("button", { name: "Clear overrides" })
    );

    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("surfaces a failed load rather than showing empty toggles", async () => {
    // What a cross-tenant view looks like: the endpoint refuses a tenant that
    // is not the caller's own, and "nothing is overridden" would be a lie.
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/settings") return res(effective);
      return Promise.reject(new Error("Forbidden"));
    });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t-other" />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /Could not load this tenant.s security overrides/
    );
    expect(
      screen.queryByRole("button", { name: "Save Overrides" })
    ).not.toBeInTheDocument();
  });

  it("hides the write controls without settings:update", async () => {
    useAuthStore.setState({
      user: { ...admin, permissions: ["settings:get"] },
      isAuthenticated: true,
      isInitializing: false,
    });
    mockGets({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    expect(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    ).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Save Overrides" })
    ).not.toBeInTheDocument();
  });
});

// ─── Every group, every control ───────────────────────────────────────────────
//
// The panel's payload builder is nine independent `if (groups.x)` blocks, and
// the rest of it is one `onChange` per control. A test that touches only the
// password group proves the sparse-payload idea but leaves the other eight
// blocks and ~20 controls unexercised — a field wired to the wrong `setField`
// key would ship silently. These exercise the whole surface against a
// deliberately *loose* baseline, so every edit below moves in the tightening
// direction the server actually accepts.

/** A baseline loose enough that every control has somewhere stricter to go. */
const looseEffective = {
  ...effective,
  password: {
    min_length: 8,
    require_uppercase: false,
    require_lowercase: false,
    require_digits: false,
    require_symbols: false,
    password_history_count: 0,
    hibp_check_enabled: false,
  },
  mfa: { mfa_enforced: false, mfa_challenge_lifetime_secs: 600 },
  lockout: {
    max_failed_login_attempts: 10,
    lockout_duration_secs: 60,
    lockout_backoff_multiplier: 1,
    max_lockout_duration_secs: 600,
  },
  token: {
    access_token_lifetime_secs: 3600,
    refresh_token_lifetime_secs: 2_592_000,
  },
  email: {
    email_verification_required: false,
    email_verification_grace_period_hours: 48,
  },
  certificate: { default_cert_validity_days: 730, max_cert_validity_days: 1095 },
  notification: { admin_notifications_enabled: false },
  opaque: {
    opaque_mode: "disabled",
    opaque_suite: "ristretto255_sha512",
    opaque_ksf: "scrypt",
  },
  privacy: { deletion_grace_period_days: 90 },
};

function mockLooseGets() {
  apiMock.get.mockImplementation((url: string) => {
    if (url === "/api/v1/settings") return res(looseEffective);
    if (url === "/api/v1/tenants/t1/settings") {
      return Promise.reject({ response: { status: 404 } });
    }
    return res({});
  });
}

/** Replace a number input's contents, the way an operator retyping it would. */
async function retype(label: string, value: string) {
  const input = screen.getByLabelText(label);
  await userEvent.clear(input);
  await userEvent.type(input, value);
}

describe("TenantSecurityOverridePanel — every group", () => {
  it("sends every password field when the password group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    );
    await retype("Minimum length", "16");
    await retype("Password history", "10");
    for (const label of [
      "Require an uppercase letter",
      "Require a lowercase letter",
      "Require a digit",
      "Require a symbol",
      "Check against known breached passwords (HIBP)",
    ]) {
      await userEvent.click(screen.getByLabelText(label));
    }
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        min_length: 16,
        require_uppercase: true,
        require_lowercase: true,
        require_digits: true,
        require_symbols: true,
        password_history_count: 10,
        hibp_check_enabled: true,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Saved.");
  });

  it("sends both MFA fields when the MFA group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override multi-factor authentication/,
      })
    );
    await userEvent.click(
      screen.getByLabelText("Require MFA for every user in this tenant")
    );
    await retype("Challenge lifetime (seconds)", "120");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        mfa_enforced: true,
        mfa_challenge_lifetime_secs: 120,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends all four lockout fields when the lockout group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override account lockout/ })
    );
    await retype("Failed attempts before lockout", "3");
    await retype("Lockout duration (seconds)", "900");
    await retype("Backoff multiplier", "3");
    await retype("Maximum lockout duration (seconds)", "7200");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        max_failed_login_attempts: 3,
        lockout_duration_secs: 900,
        lockout_backoff_multiplier: 3,
        max_lockout_duration_secs: 7200,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends both token lifetimes when the token group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override token lifetimes/ })
    );
    await retype("Access token lifetime (seconds)", "300");
    await retype("Refresh token lifetime (seconds)", "86400");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        access_token_lifetime_secs: 300,
        refresh_token_lifetime_secs: 86400,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends both email-verification fields when that group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override email verification/ })
    );
    await userEvent.click(
      screen.getByLabelText("Require a verified email address")
    );
    await retype("Verification grace period (hours)", "2");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        email_verification_required: true,
        email_verification_grace_period_hours: 2,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends both certificate validities when that group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override certificate validity/,
      })
    );
    await retype("Default certificate validity (days)", "90");
    await retype("Maximum certificate validity (days)", "180");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        default_cert_validity_days: 90,
        max_cert_validity_days: 180,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends the admin-notification flag when that group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override admin notifications/,
      })
    );
    await userEvent.click(
      screen.getByLabelText("Send admin notifications for this tenant")
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        admin_notifications_enabled: true,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends all three OPAQUE fields when the OPAQUE group is overridden", async () => {
    // The mode raises one step, the KSF to the stronger of the two — both
    // directions the server's tighten-only check accepts. The ciphersuite has
    // only one value today and so rides along unchanged.
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override OPAQUE policy/ })
    );
    await userEvent.selectOptions(screen.getByLabelText("Mode"), "optional");
    await userEvent.selectOptions(
      screen.getByLabelText("Key-stretching function"),
      "argon2id"
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        opaque_mode: "optional",
        opaque_suite: "ristretto255_sha512",
        opaque_ksf: "argon2id",
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("sends the pending-deletion window when the privacy group is overridden", async () => {
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override the pending-deletion window/,
      })
    );
    await retype("Pending-deletion window (days)", "7");
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
        deletion_grace_period_days: 7,
      }, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("unchecking a group drops its fields from the payload again", async () => {
    // The inverse of the sparse payload: an operator who opens a group, edits
    // it, then decides to inherit after all must not still ship those fields.
    mockLooseGets();
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    const lockout = await screen.findByRole("checkbox", {
      name: /Override account lockout/,
    });
    await userEvent.click(lockout);
    await retype("Failed attempts before lockout", "3");
    await userEvent.click(lockout);

    expect(
      screen.queryByLabelText("Failed attempts before lockout")
    ).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {}, { headers: { "X-Axiam-Tenant": "t1" } })
    );
  });

  it("warns before OPAQUE 'required' locks the tenant out", async () => {
    // Required refuses password login for everyone without a registration
    // record — including the operator setting it. The panel says so.
    mockLooseGets();
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override OPAQUE policy/ })
    );
    expect(
      screen.queryByText(/locks out anyone without a registration record/)
    ).not.toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText("Mode"), "required");
    expect(
      screen.getByText(/locks out anyone without a registration record/)
    ).toBeInTheDocument();
  });

  it("surfaces a failed clear instead of silently leaving the overrides in place", async () => {
    mockGets({ min_length: 16 });
    apiMock.delete.mockRejectedValue({
      response: { status: 403, data: { message: "Forbidden" } },
    });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("button", { name: /Clear All/ })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(
      within(confirm).getByRole("button", { name: "Clear overrides" })
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("Forbidden");
    // The dialog closes either way — an operator staring at a spinner over a
    // hidden error message is the failure mode this replaced.
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
  });

  it("cancelling the clear dialog leaves the override untouched", async () => {
    mockGets({ min_length: 16 });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("button", { name: /Clear All/ })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));

    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
    expect(apiMock.delete).not.toHaveBeenCalled();
    expect(
      screen.getByRole("checkbox", { name: /Override password policy/ })
    ).toBeChecked();
  });
});

// ─── T21.4 / T21.5 — the two Phase 21 groups ───────────────────────────────

/**
 * The effective view a tenant fronting one MCP publisher gets. Every value
 * differs from the server's default, so a payload assertion cannot pass by
 * coincidence.
 */
const effectiveWithOidc = {
  ...effective,
  oidc: {
    dynamic_registration: "initial_access_token",
    dcr_allowed_scopes: ["openid", "profile"],
    dcr_allowed_redirect_hosts: ["*.example.com"],
    external_client_allowed_resources: ["https://mcp.example.com/mcp"],
    dcr_max_clients: 5,
    dcr_unused_client_ttl_days: 7,
    cimd: {
      enabled: true,
      allow_http: false,
      trusted_client_id_domains: ["mcp.example.com"],
      trusted_redirect_domains: [],
      restrict_same_domain: false,
      confidential_only: false,
      min_cache_secs: 600,
      max_cache_secs: 86_400,
      max_metadata_bytes: 4_000,
    },
  },
};

function mockGetsWithOidc(override: unknown | { notFound: true }) {
  apiMock.get.mockImplementation((url: string) => {
    if (url === "/api/v1/settings") return res(effectiveWithOidc);
    if (url === "/api/v1/tenants/t1/settings") {
      if (override && (override as { notFound?: true }).notFound) {
        return Promise.reject({ response: { status: 404 } });
      }
      return res(override);
    }
    return res({});
  });
}

describe("TenantSecurityOverridePanel — dynamic registration and CIMD", () => {
  it("offers both groups, un-overridden, when the tenant inherits everything", async () => {
    mockGetsWithOidc({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    for (const name of [
      /Override dynamic client registration/,
      /Override client ID metadata documents/,
    ]) {
      expect(await screen.findByRole("checkbox", { name })).not.toBeChecked();
    }
  });

  // The defect this closes: before the two groups existed, saving *any* group
  // from this panel sent a payload with no `dcr_*` and no `cimd` key — and this
  // endpoint replaces the override row whole, so an org admin tightening a
  // password rule discarded whatever registration posture the tenant had set
  // from its own settings page. Finding A's shape, one level down.
  it("sends no dcr_* or cimd key while both groups are unchecked", async () => {
    mockGetsWithOidc({ notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override password policy/ })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    const sent = apiMock.put.mock.calls[0][1] as Record<string, unknown>;
    expect(sent).not.toHaveProperty("cimd");
    expect(sent).not.toHaveProperty("dynamic_registration");
    expect(sent).not.toHaveProperty("external_client_allowed_resources");
  });

  it("sends the whole CIMD posture under one key when its group is checked", async () => {
    mockGetsWithOidc({ notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override client ID metadata documents/,
      })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
      cimd: effectiveWithOidc.oidc.cimd,
    }, { headers: { "X-Axiam-Tenant": "t1" } });
  });

  it("sends all six DCR fields when that group is checked", async () => {
    mockGetsWithOidc({ notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override dynamic client registration/,
      })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith("/api/v1/tenants/t1/settings", {
      dynamic_registration: "initial_access_token",
      dcr_allowed_scopes: ["openid", "profile"],
      dcr_allowed_redirect_hosts: ["*.example.com"],
      external_client_allowed_resources: ["https://mcp.example.com/mcp"],
      dcr_max_clients: 5,
      dcr_unused_client_ttl_days: 7,
    }, { headers: { "X-Axiam-Tenant": "t1" } });
  });

  it("re-checks the groups a stored override already touches", async () => {
    mockGetsWithOidc({ cimd: effectiveWithOidc.oidc.cimd, dcr_max_clients: 3 });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    expect(
      await screen.findByRole("checkbox", {
        name: /Override client ID metadata documents/,
      })
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", {
        name: /Override dynamic client registration/,
      })
    ).toBeChecked();
  });

  it("blocks the save while the overridden posture carries a refusal", async () => {
    mockGetsWithOidc({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);

    await userEvent.click(
      await screen.findByRole("checkbox", {
        name: /Override client ID metadata documents/,
      })
    );
    fireEvent.change(
      screen.getByLabelText("Trusted publisher domains (one per line)"),
      { target: { value: "*" } }
    );

    expect(
      await screen.findByText(/"\*" matches every host/)
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Save Overrides" })
    ).toBeDisabled();
    expect(apiMock.put).not.toHaveBeenCalled();
  });
});

// ─── S-7b — server certificate names ──────────────────────────────────────────

describe("TenantSecurityOverridePanel — S-7b server certificate names", () => {
  /** The merged view with an effective list, and the override behind it. */
  function mockNames(effectiveNames: string[], override: unknown | { notFound: true }) {
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/settings")
        return res({
          ...effective,
          certificate: {
            ...effective.certificate,
            server_cert_allowed_names: effectiveNames,
          },
        });
      if (url === "/api/v1/tenants/t1/settings") {
        if (override && (override as { notFound?: true }).notFound) {
          return Promise.reject({ response: { status: 404 } });
        }
        return res(override);
      }
      return res({});
    });
  }

  const group = () =>
    screen.findByRole("checkbox", { name: /Override Server certificate names/ });

  it("I4: unchecked when nothing is overridden, and no key is sent", async () => {
    mockNames([".lakeside.internal"], { notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(await group()).not.toBeChecked();
    await userEvent.click(screen.getByRole("checkbox", { name: /Override admin notifications/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).not.toHaveProperty("server_cert_allowed_names");
  });

  it("shows the effective list the server read back, whatever the group says", async () => {
    mockNames([".plant.lakeside.internal"], { notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await group();
    const list = screen.getByRole("list", { name: "Allowed server names" });
    expect(within(list).getByText(".plant.lakeside.internal")).toBeInTheDocument();
    expect(screen.getByText(/Effective for this tenant/)).toBeInTheDocument();
  });

  it("I4: with no allow-list at all, says every Server request is refused", async () => {
    mockGets({ notFound: true }); // the merged view carries no field
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await group();
    expect(
      screen.getByText(/Empty — every Server certificate request is refused/)
    ).toBeInTheDocument();
  });

  // The regression: this PUT replaces the override whole, so without the
  // group a save of any other group discarded a narrowing the tenant had set
  // — and the tenant went back to the organization's wider list.
  it("re-checks a stored narrowing and carries it through a save of another group", async () => {
    mockNames([".plant.lakeside.internal"], {
      server_cert_allowed_names: [".plant.lakeside.internal"],
    });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(await group()).toBeChecked();
    await userEvent.click(screen.getByRole("checkbox", { name: /Override admin notifications/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).toMatchObject({
      server_cert_allowed_names: [".plant.lakeside.internal"],
      admin_notifications_enabled: true,
    });
  });

  it("an explicit empty override is kept, and is not mistaken for inheriting", async () => {
    mockNames([], { server_cert_allowed_names: [] });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(await group()).toBeChecked();
    expect(screen.getByText(/Checked with no entries, this tenant issues no Server/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).toEqual({ server_cert_allowed_names: [] });
  });

  it("narrows by editing rows, and sends the list trimmed", async () => {
    mockNames([".lakeside.internal", "10.0.0.0/8"], { notFound: true });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await userEvent.click(await group());
    // Seeded from the effective list, so opening the group changes nothing yet.
    expect(screen.getByLabelText("Allowed name 1")).toHaveValue(".lakeside.internal");
    const first = screen.getByLabelText("Allowed name 1");
    await userEvent.clear(first);
    await userEvent.type(first, " .plant.lakeside.internal");
    await userEvent.click(screen.getByRole("button", { name: "Remove allowed name 2" }));
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).toEqual({
      server_cert_allowed_names: [".plant.lakeside.internal"],
    });
  });

  it("shows the server's refusal of a widening as it comes", async () => {
    mockNames([".lakeside.internal"], { notFound: true });
    const message =
      'Tenant override violates org baseline: server_cert_allowed_names: ".example.com" is not within the org baseline; a tenant may remove an entry or narrow one, never add or widen one';
    apiMock.put.mockRejectedValue({ response: { status: 400, data: { message } } });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await userEvent.click(await group());
    await userEvent.click(screen.getByRole("button", { name: "Add entry" }));
    fireEvent.change(screen.getByLabelText("Allowed name 2"), {
      target: { value: ".example.com" },
    });
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
  });
});

describe("TenantSecurityOverridePanel — SAML IdP and SSF switches (P23W4-07)", () => {
  const group = () =>
    screen.findByRole("checkbox", {
      name: /Override SAML identity provider and security events/,
    });

  function mockSurfaces(
    oidc: { saml_idp_enabled: boolean; ssf_enabled: boolean },
    override: unknown
  ) {
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/settings") return res({ ...effective, oidc });
      if (url === "/api/v1/tenants/t1/settings") return res(override);
      return res({});
    });
  }

  it("is unchecked, and sends no surface key, while the tenant overrides neither", async () => {
    mockSurfaces({ saml_idp_enabled: true, ssf_enabled: true }, {});
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(await group()).not.toBeChecked();
    await userEvent.click(
      screen.getByRole("checkbox", { name: /Override admin notifications/ })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    const body = apiMock.put.mock.calls[0][1];
    expect(body).not.toHaveProperty("saml_idp_enabled");
    expect(body).not.toHaveProperty("ssf_enabled");
  });

  // The regression: this PUT replaces the override whole, so without the group
  // a save of any other group discarded a surface the tenant had switched off.
  it("re-checks a stored 'off' and carries it through a save of another group", async () => {
    mockSurfaces({ saml_idp_enabled: true, ssf_enabled: false }, { ssf_enabled: false });
    apiMock.put.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(await group()).toBeChecked();
    expect(screen.getByText(/Turned off for this tenant/)).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("checkbox", { name: /Override admin notifications/ })
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).toMatchObject({
      saml_idp_enabled: true,
      ssf_enabled: false,
      admin_notifications_enabled: true,
    });
  });

  it("shows a surface the organization disabled as disabled above, and not switchable on", async () => {
    mockSurfaces({ saml_idp_enabled: false, ssf_enabled: true }, {});
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await userEvent.click(await group());
    expect(screen.getByText(/Disabled by the organization/)).toBeInTheDocument();
    expect(
      screen.getByLabelText(/SAML 2.0 identity provider/, { exact: false })
    ).toBeDisabled();
  });
});

describe("TenantSecurityOverridePanel — what the token, sign-in and notification settings do", () => {
  it("describes each of the six fields with the text and keeps it editable", async () => {
    mockGets({ notFound: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    for (const name of [
      /Override multi-factor authentication/,
      /Override token lifetimes/,
      /Override email verification/,
      /Override admin notifications/,
    ]) {
      await userEvent.click(await screen.findByRole("checkbox", { name }));
    }
    const fields: [string, string][] = [
      ["Challenge lifetime (seconds)", SETTING_EFFECT.mfaChallengeLifetime],
      ["Access token lifetime (seconds)", SETTING_EFFECT.accessTokenLifetime],
      ["Refresh token lifetime (seconds)", SETTING_EFFECT.refreshTokenLifetime],
      ["Require a verified email address", SETTING_EFFECT.emailVerificationRequired],
      ["Verification grace period (hours)", SETTING_EFFECT.emailVerificationGracePeriod],
      ["Send admin notifications for this tenant", SETTING_EFFECT.adminNotifications],
    ];
    for (const [label, text] of fields) {
      const field = screen.getByLabelText(label);
      expect(field).toHaveAccessibleDescription(text);
      expect(field).toBeEnabled();
    }
  });
});

// B-01: this PUT replaces the stored override, so a save must start from it and
// change only what the form shows.
describe("TenantSecurityOverridePanel — a save keeps the stored override", () => {
  async function save() {
    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    return apiMock.put.mock.calls[0][1] as Record<string, unknown>;
  }

  beforeEach(() => {
    apiMock.put.mockResolvedValue(res({}));
  });

  it("keeps every member of the override through an unrelated save", async () => {
    const stored = fullStoredOverride();
    mockGets(stored);
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await screen.findByRole("checkbox", { name: /Override password policy/ });

    const body = await save();
    expect(Object.keys(stored).filter((k) => !(k in body))).toEqual([]);
    expect(body.a_member_newer_than_this_console).toBe("kept");
  });

  it("keeps the members without a control when a group is added or removed", async () => {
    mockGets({ sensitive_scopes_enabled: false, default_locale: "it", mfa_enforced: true });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Override multi-factor/ })
    );
    await userEvent.click(
      screen.getByRole("checkbox", { name: /Override password policy/ })
    );

    const body = await save();
    expect(body).toMatchObject({ sensitive_scopes_enabled: false, default_locale: "it" });
    expect(body.min_length).toBe(12);
    // The unticked group's fields are gone: that is how it is cleared.
    expect(body).not.toHaveProperty("mfa_enforced");
    expect(body).not.toHaveProperty("mfa_challenge_lifetime_secs");
  });

  // The server serialises a member it does not override as `null`.
  it("does not take a null member for an override", async () => {
    mockGets({ min_length: null, mfa_enforced: true, cimd: null });
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t1" />);
    expect(
      await screen.findByRole("checkbox", { name: /Override multi-factor/ })
    ).toBeChecked();
    expect(
      screen.getByRole("checkbox", { name: /Override password policy/ })
    ).not.toBeChecked();

    const body = await save();
    expect(body).not.toHaveProperty("min_length");
    expect(body).not.toHaveProperty("cimd");
  });

  it("seeds from the override when it loads only on a second attempt", async () => {
    let fail = true;
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/settings") return res(effective);
      return fail
        ? Promise.reject({ response: { status: 500 } })
        : res({ mfa_enforced: true });
    });
    const { client } = renderWithProviders(
      <TenantSecurityOverridePanel tenantId="t1" />
    );
    await screen.findByText(/Could not load this tenant.s security overrides/);

    fail = false;
    await client.refetchQueries();

    expect(
      await screen.findByRole("checkbox", { name: /Override multi-factor/ })
    ).toBeChecked();
  });
});
