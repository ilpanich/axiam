import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { ProfilePage } from "./ProfilePage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore, type AuthUser } from "@/stores/auth";

const authUser: AuthUser = {
  id: "u1",
  username: "admin",
  email: "admin@x.io",
  permissions: ["*"],
  tenant_id: "t1",
  tenantSlug: "acme",
  orgSlug: "acme-org",
};

const profile = {
  id: "u1",
  username: "admin",
  email: "admin@x.io",
  display_name: "Admin User",
  mfa_enabled: false,
  email_verified: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  status: "Active",
  metadata: { display_name: "Admin User" },
  is_locked: false,
  locked_until: null,
  failed_login_attempts: 0,
};

function mockGetByUrl(handlers: Record<string, unknown>) {
  apiMock.get.mockImplementation((url: string) => {
    for (const key of Object.keys(handlers)) {
      if (url === key) return Promise.resolve(res(handlers[key]));
    }
    return Promise.reject(new Error("unexpected GET " + url));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: authUser,
    tenantSlug: "acme",
    orgSlug: "acme-org",
    isAuthenticated: true,
    isInitializing: false,
  });
});

afterEach(() => {
  useAuthStore.setState({
    user: null,
    tenantSlug: null,
    orgSlug: null,
    isAuthenticated: false,
    isInitializing: true,
  });
});

describe("ProfilePage", () => {
  it("shows a loading spinner before data resolves", () => {
    apiMock.get.mockReturnValue(new Promise(() => {}));
    const { container } = renderWithProviders(<ProfilePage />);
    // While loading, only a spinner renders (the "My Profile" header and all
    // profile content are gated behind the resolved query).
    expect(container.querySelector("svg.animate-spin")).toBeInTheDocument();
    expect(screen.queryByText("My Profile")).not.toBeInTheDocument();
    expect(screen.queryByText("@admin")).not.toBeInTheDocument();
  });

  it("shows an error message when the profile fails to load", async () => {
    apiMock.get.mockRejectedValue(new Error("boom"));
    renderWithProviders(<ProfilePage />);
    expect(
      await screen.findByText("Failed to load profile. Please refresh the page.")
    ).toBeInTheDocument();
  });

  it("renders profile details, verified badge, and MFA enabled status", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [
        { method_id: "m1", method_type: "Totp", name: "Auth app", created_at: "2026-01-01T00:00:00Z" },
      ],
    });
    renderWithProviders(<ProfilePage />);
    expect(await screen.findAllByText("Admin User")).toHaveLength(2);
    expect(screen.getByText("@admin")).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(await screen.findByText("Enabled · 1 method")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Change Password" })).toHaveAttribute(
      "href",
      "/profile/change-password"
    );
    expect(screen.getByRole("link", { name: "Manage MFA" })).toHaveAttribute(
      "href",
      "/profile/mfa"
    );
  });

  it("shows Unverified badge, resend button, and pluralized MFA disabled copy", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    renderWithProviders(<ProfilePage />);
    expect(await screen.findByText("Unverified")).toBeInTheDocument();
    expect(screen.getByText("Disabled — recommended for security")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Resend verification email" })
    ).toBeInTheDocument();
  });

  it("keeps the profile in place when the linked providers fail to load", async () => {
    // The section at the foot of the page (U-2b) has its own query. Its
    // failure must stay inside it: no remount of the rest of the page, no
    // refetch loop — the button above it is the same element afterwards.
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    renderWithProviders(<ProfilePage />);
    const resend = await screen.findByRole("button", { name: "Resend verification email" });
    expect(
      await screen.findByText("Could not load your linked providers.")
    ).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole("button", { name: "Resend verification email" })).toBe(resend);
    const linkFetches = apiMock.get.mock.calls.filter(
      ([url]) => url === "/api/v1/users/me/federation-links",
    );
    expect(linkFetches).toHaveLength(1);
  });

  it("resends the verification email through the authenticated endpoint", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.post.mockResolvedValue(res(undefined));
    renderWithProviders(<ProfilePage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" })
    );
    // `/auth/resend-verification` is the PUBLIC endpoint: it takes an address
    // from an unauthenticated caller and therefore answers a constant 200
    // whatever happens, which is why this button used to report success while
    // doing nothing. The self-service route reads the address off the caller's
    // own record and needs no body at all.
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/users/me/resend-verification"
      )
    );
    expect(
      await screen.findByText(/Verification email sent/)
    ).toBeInTheDocument();
  });

  it("says the address is already verified rather than reporting success", async () => {
    // The case that made the old button most misleading: nothing was sent, and
    // the page said it had been.
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.post.mockRejectedValue({ response: { status: 409 } });
    renderWithProviders(<ProfilePage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" })
    );
    expect(
      await screen.findByText(/already verified/)
    ).toBeInTheDocument();
  });

  it("names the daily limit when one has been reached", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.post.mockRejectedValue({ response: { status: 429 } });
    renderWithProviders(<ProfilePage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" })
    );
    expect(
      await screen.findByText(/too many verification emails/)
    ).toBeInTheDocument();
  });

  it("shows a generic failure for anything else", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.post.mockRejectedValue(new Error("nope"));
    renderWithProviders(<ProfilePage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" })
    );
    expect(
      await screen.findByText("Could not send the verification email. Try again later.")
    ).toBeInTheDocument();
  });

  it("no longer depends on tenant context being in the auth store", async () => {
    // The old call needed `tenant_id` and `email` from the store and rejected
    // locally without them — a failure mode that looked identical to a server
    // error and had nothing to do with the server. The address now comes off
    // the caller's own record, server-side.
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, email_verified: false },
      "/api/v1/users/u1/mfa-methods": [],
    });
    useAuthStore.setState({ user: { ...authUser, tenant_id: "", email: "" } });
    apiMock.post.mockResolvedValue(res(undefined));
    renderWithProviders(<ProfilePage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" })
    );
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/users/me/resend-verification"
      )
    );
  });

  it("enters edit mode, submits updated fields, and returns to view mode", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.put.mockResolvedValue(res({ ...profile, display_name: "New Name" }));
    renderWithProviders(<ProfilePage />);

    await userEvent.click(await screen.findByRole("button", { name: /Edit Profile/ }));
    const displayNameInput = screen.getByLabelText("Display Name");
    await userEvent.clear(displayNameInput);
    await userEvent.type(displayNameInput, "New Name");
    await userEvent.click(screen.getByRole("button", { name: "Save Changes" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/users/u1", {
        email: "admin@x.io",
        metadata: { display_name: "New Name" },
      })
    );
    await waitFor(() =>
      expect(screen.queryByLabelText("Display Name")).not.toBeInTheDocument()
    );
  });

  // SB-08: the email is the password-recovery address, so changing it needs
  // the current password, and the new address must be verified before use.
  it("asks for the current password when the email changes and sends it", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.put.mockResolvedValue(res({ ...profile, email: "new@x.io", email_verified: false }));
    renderWithProviders(<ProfilePage />);

    await userEvent.click(await screen.findByRole("button", { name: /Edit Profile/ }));
    expect(screen.queryByLabelText("Current password")).not.toBeInTheDocument();
    const emailInput = screen.getByLabelText("Email");
    await userEvent.clear(emailInput);
    await userEvent.type(emailInput, "new@x.io");

    // Not sent without it.
    await userEvent.click(screen.getByRole("button", { name: "Save Changes" }));
    expect(
      await screen.findByText("Enter your current password to change your email address.")
    ).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();

    await userEvent.type(screen.getByLabelText("Current password"), "pw-123");
    await userEvent.click(screen.getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/users/u1", {
        email: "new@x.io",
        metadata: { display_name: "Admin User" },
        current_password: "pw-123",
      })
    );
    expect(await screen.findByText(/We sent a verification link to new@x.io/)).toBeInTheDocument();
  });

  it("shows an error banner in edit mode when the update fails", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.put.mockRejectedValue({ response: { data: { error: "Email already in use." } } });
    renderWithProviders(<ProfilePage />);

    await userEvent.click(await screen.findByRole("button", { name: /Edit Profile/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save Changes" }));

    expect(await screen.findByText("Email already in use.")).toBeInTheDocument();
  });

  // Regression: this page extracted `response.data.message` inline and rendered
  // it with no redaction, so a server body that echoed a credential reached the
  // screen verbatim. Routing through getApiErrorMessage closes that; this test
  // is what stops it reopening.
  it("redacts a credential echoed in the failure message", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [],
    });
    apiMock.put.mockRejectedValue({
      response: { data: { message: 'rejected {"password":"hunter2"}' } },
    });
    renderWithProviders(<ProfilePage />);

    await userEvent.click(await screen.findByRole("button", { name: /Edit Profile/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save Changes" }));

    expect(await screen.findByText(/redacted/)).toBeInTheDocument();
    expect(screen.queryByText(/hunter2/)).not.toBeInTheDocument();
  });

  it("cancels edit mode without saving", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": profile,
      "/api/v1/users/u1/mfa-methods": [],
    });
    renderWithProviders(<ProfilePage />);
    await userEvent.click(await screen.findByRole("button", { name: /Edit Profile/ }));
    expect(screen.getByLabelText("Display Name")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Display Name")).not.toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("omits the display name section in view mode when unset", async () => {
    mockGetByUrl({
      "/api/v1/users/u1": { ...profile, display_name: undefined, metadata: {} },
      "/api/v1/users/u1/mfa-methods": [],
    });
    renderWithProviders(<ProfilePage />);
    expect(await screen.findByText("@admin")).toBeInTheDocument();
    expect(screen.queryByText("Display Name")).not.toBeInTheDocument();
  });
});
