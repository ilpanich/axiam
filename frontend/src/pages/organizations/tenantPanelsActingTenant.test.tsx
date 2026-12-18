import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { TenantSecurityOverridePanel } from "./SecurityOverridePanel";
import { TenantEmailConfigPanel } from "./EmailConfigPanel";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore, type AuthUser } from "@/stores/auth";

/**
 * U-3. An organization admin opens a tenant's detail page while the top-right
 * dropdown still names the ORGANIZATION. The panels' endpoints enforce
 * `tenant_id == acting tenant`, so unless the panel says which tenant it is
 * acting on, the server answers 403 — which the page used to show as a red
 * error. The store below is the organization scope; the panels show `t-url`.
 */
const orgAdmin: AuthUser = {
  id: "u1",
  username: "orgadmin",
  email: "orgadmin@example.com",
  permissions: [
    "settings:get",
    "settings:update",
    "email_config:read",
    "email_config:write",
  ],
  tenant_id: "org-scope",
  principal_tenant_id: "org-scope",
  organization_level: true,
};

const HEADER = { headers: { "X-Axiam-Tenant": "t-url" } };

const effective = {
  id: "s1",
  scope: "Tenant",
  scope_id: "t-url",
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

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: orgAdmin,
    isAuthenticated: true,
    isInitializing: false,
  });
});

describe("TenantSecurityOverridePanel acting tenant", () => {
  it("reads the override AND the effective baseline as the URL tenant", async () => {
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/settings"
        ? res(effective)
        : Promise.reject({ response: { status: 404 } })
    );
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t-url" />);
    await screen.findByRole("checkbox", { name: /Override password policy/ });

    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/tenants/t-url/settings",
      HEADER
    );
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/settings", HEADER);
  });

  it("saves and clears as the URL tenant", async () => {
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/settings"
        ? res(effective)
        : res({ min_length: 14 })
    );
    apiMock.put.mockResolvedValue(res({}));
    apiMock.delete.mockResolvedValue(res({}));
    renderWithProviders(<TenantSecurityOverridePanel tenantId="t-url" />);

    await userEvent.click(
      await screen.findByRole("button", { name: "Save Overrides" })
    );
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        "/api/v1/tenants/t-url/settings",
        expect.anything(),
        HEADER
      )
    );

    await userEvent.click(screen.getByRole("button", { name: /Clear All/ }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Clear overrides" })
    );
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith(
        "/api/v1/tenants/t-url/settings",
        HEADER
      )
    );
  });

  it("explains a 403 in plain words, with a way to switch", async () => {
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/settings"
        ? res(effective)
        : Promise.reject({
            message: "Request failed with status code 403",
            isAxiosError: true,
            response: { status: 403 },
          })
    );
    renderWithProviders(
      <TenantSecurityOverridePanel tenantId="t-url" tenantName="Acme" />
    );
    expect(
      await screen.findByText(/You don.t have access to manage this tenant.s overrides/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Request failed/)).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Switch to this tenant/ })
    ).toBeInTheDocument();
  });
});

describe("TenantEmailConfigPanel acting tenant", () => {
  it("reads, saves, deletes and test-sends as the URL tenant", async () => {
    apiMock.get.mockResolvedValue(
      res({ from_name: "Acme", from_email: "hello@acme.test" })
    );
    apiMock.put.mockResolvedValue(res({}));
    apiMock.delete.mockResolvedValue(res({}));
    apiMock.post.mockResolvedValue(
      res({ provider: "smtp", to: "a@b.c", message_id: null })
    );
    renderWithProviders(<TenantEmailConfigPanel tenantId="t-url" />);
    await screen.findByRole("button", { name: "Save Overrides" });
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/tenants/t-url/email-config",
      HEADER
    );

    await userEvent.click(screen.getByRole("button", { name: "Save Overrides" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        "/api/v1/tenants/t-url/email-config",
        expect.anything(),
        HEADER
      )
    );

    await userEvent.click(screen.getByRole("button", { name: "Clear All" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Clear overrides" })
    );
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith(
        "/api/v1/tenants/t-url/email-config",
        HEADER
      )
    );

    await userEvent.click(screen.getByRole("button", { name: /Send test email/ }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/tenants/t-url/email-config/test",
        undefined,
        HEADER
      )
    );
  });

  it("explains a 403 in plain words, with a way to switch", async () => {
    apiMock.get.mockRejectedValue({
      message: "Request failed with status code 403",
      isAxiosError: true,
      response: { status: 403 },
    });
    renderWithProviders(
      <TenantEmailConfigPanel tenantId="t-url" tenantName="Acme" />
    );
    expect(
      await screen.findByText(/You don.t have access to manage this tenant.s overrides/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Request failed/)).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /Switch to this tenant/ })
    ).toBeInTheDocument();
  });
});
