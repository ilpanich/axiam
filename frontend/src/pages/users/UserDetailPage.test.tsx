import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { UserDetailPage } from "./UserDetailPage";
import { makeClient } from "@/test/renderWithProviders";
import { setToastDispatch } from "@/hooks/useToast";
import { ASSIGNMENT_GONE } from "@/lib/assignmentText";
import { useAuthStore, type AuthUser } from "@/stores/auth";

const user = {
  id: "u1",
  username: "alice",
  email: "alice@x.io",
  display_name: "Alice Smith",
  mfa_enabled: true,
  email_verified: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-02T00:00:00Z",
  status: "Active",
  metadata: { display_name: "Alice Smith" },
  is_locked: false,
  locked_until: null,
  failed_login_attempts: 0,
};

const mfaMethods = [
  { method_id: "m1", method_type: "Totp", name: "Authenticator", created_at: "2026-01-01T00:00:00Z" },
];

const roles = [
  { id: "r1", name: "Admin", is_global: true, created_at: "t" },
  { id: "r2", name: "Viewer", is_global: false, created_at: "t" },
];

const federationLinks = [
  {
    id: "fl1",
    tenant_id: "t1",
    user_id: "u1",
    federation_config_id: "fc1",
    external_subject: "okta|00u123",
    external_email: "alice@corp.example",
    created_at: "2026-01-03T00:00:00Z",
    updated_at: "2026-01-03T00:00:00Z",
  },
];

const federationConfigs = [
  { id: "fc1", provider: "Okta", protocol: "oidc", enabled: true },
];

const URLS = {
  user: "/api/v1/users/u1",
  mfa: "/api/v1/users/u1/mfa-methods",
  roles: "/api/v1/roles",
  federationLinks: "/api/v1/federation-links/user/u1",
  federationConfigs: "/api/v1/federation-configs",
};

const TENANTS = [
  { id: "t1", name: "Production", slug: "production", status: "Active", kind: "standard", organization_id: "o1", created_at: "t" },
  { id: "t2", name: "Staging", slug: "staging", status: "Active", kind: "standard", organization_id: "o1", created_at: "t" },
];

/**
 * An organization-level administrator that has not switched into a tenant —
 * the one standing in which an assignment may name the tenants it reaches.
 */
function asOrganizationAdmin() {
  const u: AuthUser = {
    id: "admin",
    username: "org-admin",
    email: "org-admin@x.io",
    permissions: ["*"],
    tenant_id: "org-tenant",
    principal_tenant_id: "org-tenant",
    org_id: "o1",
    organization_level: true,
  };
  useAuthStore.setState({
    user: u,
    activeTenantId: null,
    isAuthenticated: true,
    isInitializing: false,
  });
}

/** The federation panel is gated; give the operator the permissions it needs. */
function asFederationAdmin(permissions = ["federation:list", "federation:delete"]) {
  const u: AuthUser = {
    id: "admin",
    username: "admin",
    email: "admin@x.io",
    permissions,
    tenant_id: "t1",
  };
  useAuthStore.setState({ user: u, isAuthenticated: true, isInitializing: false });
}

function routeGet(map: Record<string, unknown>) {
  apiMock.get.mockImplementation((url: string) => {
    if (url in map) return Promise.resolve(res(map[url]));
    return Promise.resolve(res([]));
  });
}

function defaults(overrides: Record<string, unknown> = {}) {
  return { [URLS.user]: user, [URLS.mfa]: mfaMethods, [URLS.roles]: roles, ...overrides };
}

function renderPage() {
  const client = makeClient();
  const router = createMemoryRouter(
    [{ path: "/users/:userId", element: <UserDetailPage /> }],
    { initialEntries: ["/users/u1"] }
  );
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: null,
    // Reset alongside `user`: the assignment dialog reads both to decide
    // whether a grant may name tenants, so a leaked selection would change
    // what a later test renders.
    activeTenantId: null,
    isAuthenticated: false,
    isInitializing: false,
  });
});

describe("UserDetailPage", () => {
  it("shows the signature algorithm of a passkey that records one", async () => {
    routeGet(
      defaults({
        [URLS.mfa]: [
          {
            method_id: "m2",
            method_type: "Passkey",
            name: "Laptop",
            created_at: "2026-01-01T00:00:00Z",
            algorithm: "EdDSA",
          },
        ],
      }),
    );
    renderPage();
    expect(await screen.findByText("EdDSA")).toBeInTheDocument();
  });

  it("shows an error state when the user fails to load", async () => {
    apiMock.get.mockImplementation((url: string) => {
      if (url === URLS.user) return Promise.reject(new Error("nope"));
      return Promise.resolve(res([]));
    });
    renderPage();
    expect(
      await screen.findByText("User not found or failed to load.")
    ).toBeInTheDocument();
  });

  it("renders the user info, MFA methods and role section", async () => {
    routeGet(defaults());
    renderPage();
    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("alice@x.io")).toBeInTheDocument();
    expect(screen.getByText("Alice Smith")).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText("Enabled")).toBeInTheDocument();
    expect(await screen.findByText("Authenticator")).toBeInTheDocument();
    expect(screen.getByText("TOTP")).toBeInTheDocument();
  });

  it("edits the user and submits the update", async () => {
    routeGet(defaults());
    apiMock.put.mockResolvedValue(res({ ...user, email: "new@x.io" }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Email *")).toHaveValue("alice@x.io");
    const email = within(dialog).getByLabelText("Email *");
    await userEvent.clear(email);
    await userEvent.type(email, "new@x.io");
    // Toggle active off.
    await userEvent.click(within(dialog).getByLabelText("Active"));
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/users/u1", {
        email: "new@x.io",
        // The service folds display_name into metadata on the wire.
        metadata: { display_name: "Alice Smith" },
        status: "Inactive",
      })
    );
  });

  it("validates a blank email when editing", async () => {
    routeGet(defaults());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.clear(within(dialog).getByLabelText("Email *"));
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Email is required.")).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("surfaces an edit error from the service", async () => {
    routeGet(defaults());
    apiMock.put.mockRejectedValue(new Error("Update failed"));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    expect(await screen.findByText("Update failed")).toBeInTheDocument();
  });

  it("removes an MFA method after confirmation", async () => {
    routeGet(defaults());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Remove Authenticator" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove MFA Method/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/u1/mfa-methods/m1")
    );
  });

  it("resets MFA after confirmation", async () => {
    routeGet(defaults());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Reset MFA/ }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/re-enroll/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/u1/reset-mfa")
    );
  });

  it("shows the server's sentence when a self-reset is refused under an enforcing tenant", async () => {
    // T-267 / M-2. The refusal reaches an administrator only on their OWN
    // account, which is the self-service branch. Before the dialog carried an
    // error the request failed silently and the button read as dead.
    routeGet(defaults());
    apiMock.post.mockRejectedValue({
      response: {
        status: 403,
        data: {
          error: "mfa_enforced",
          message:
            "your tenant requires multi-factor authentication; an administrator must reset it for you",
        },
      },
    });
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Reset MFA/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      /an administrator must reset it for you/
    );
    // The dialog stays open so the message is readable.
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("points an administrator on their OWN account to the profile pages (SB-08 nit)", async () => {
    // The server treats these as self-service and needs the current password,
    // which this page does not collect.
    const self: AuthUser = {
      id: "u1",
      username: "alice",
      email: "alice@x.io",
      permissions: ["*"],
      tenant_id: "t1",
    };
    useAuthStore.setState({ user: self, isAuthenticated: true, isInitializing: false });
    routeGet(defaults());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Remove Authenticator" }));
    expect(
      within(screen.getByRole("dialog")).getByText(/This is your own account/)
    ).toBeInTheDocument();
  });

  it("disables Reset MFA when there are no MFA methods", async () => {
    routeGet(defaults({ [URLS.mfa]: [] }));
    renderPage();
    await screen.findByText("alice");
    expect(await screen.findByText("No MFA methods registered.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Reset MFA/ })).toBeDisabled();
  });

  it("validates role selection then assigns a role", async () => {
    routeGet(defaults());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    // Submit without selecting -> validation error.
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Please select a role.")).toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/users", { user_id: "u1" })
    );
  });

  it("surfaces the server's own sentence when an assignment is refused", async () => {
    // Anything but the duplicate `409` is worth the server's own words.
    routeGet(defaults());
    apiMock.post.mockRejectedValue({
      response: {
        status: 400,
        data: { error: "validation_error", message: "Role is not assignable here" },
      },
    });
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(await screen.findByText("Role is not assignable here")).toBeInTheDocument();
  });

  it("words the duplicate 409 for a user", async () => {
    routeGet(defaults());
    apiMock.post.mockRejectedValue({
      response: {
        status: 409,
        data: { error: "already_exists", message: "Entity already exists: role_assignment" },
      },
    });
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(
      await screen.findByText("This user already has this role on the selected scope.")
    ).toBeInTheDocument();
  });

  it("falls back to a written sentence when the request never landed", async () => {
    // No response body to read, so `err.message` is all there is — and it is a
    // developer string ("Network Error", "timeout of 0ms exceeded"). The
    // dialog's own fallback says more to an operator than any of them.
    routeGet(defaults());
    apiMock.post.mockRejectedValue(new Error("Network Error"));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(await screen.findByText("Failed to assign role.")).toBeInTheDocument();
  });

  it("confines an assignment to the tenants the operator picks", async () => {
    // The gap this closes: assigning from the user's own page posted a bare
    // `{ user_id }`, which at organization scope is a grant over every tenant
    // in the organization — and the page offered no way to see that, let alone
    // narrow it.
    asOrganizationAdmin();
    routeGet(
      defaults({
        "/api/v1/organizations/o1/tenants": { items: TENANTS, total: 2 },
      })
    );
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r1");
    await userEvent.click(await within(dialog).findByRole("checkbox", { name: "Production" }));
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Staging" }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/users", {
        user_id: "u1",
        tenant_scope: ["t1", "t2"],
      })
    );
  });

  it("scopes an assignment to a resource", async () => {
    routeGet(defaults({ "/api/v1/resources": { items: [{ id: "res1", name: "billing-service", tenant_id: "t1" }], total: 1 } }));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r2");
    await userEvent.selectOptions(
      await within(dialog).findByLabelText("Scope"),
      "res1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r2/users", {
        user_id: "u1",
        resource_id: "res1",
      })
    );
  });

  it("shows a message when no roles are available to assign", async () => {
    routeGet(defaults({ [URLS.roles]: [] }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    expect(
      await screen.findByText("No roles available. Create roles in the Roles page first.")
    ).toBeInTheDocument();
  });

  it("renders an unverified/disabled/inactive user with the fallback labels", async () => {
    routeGet(
      defaults({
        [URLS.user]: {
          ...user,
          display_name: undefined,
          metadata: {},
          email_verified: false,
          mfa_enabled: false,
          status: "Inactive",
        },
      })
    );
    renderPage();
    expect(await screen.findByText("Not verified")).toBeInTheDocument();
    expect(screen.getByText("Disabled")).toBeInTheDocument();
  });

  // ─── Federated identities ──────────────────────────────────────────────────

  it("hides the federated identities section without federation:list", async () => {
    routeGet(defaults());
    renderPage();
    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.queryByText("Federated Identities")).not.toBeInTheDocument();
    expect(apiMock.get).not.toHaveBeenCalledWith(URLS.federationLinks);
  });

  it("lists a user's linked identities, resolving the provider name", async () => {
    asFederationAdmin();
    routeGet(
      defaults({
        [URLS.federationLinks]: federationLinks,
        [URLS.federationConfigs]: federationConfigs,
      })
    );
    renderPage();

    expect(await screen.findByText("Federated Identities")).toBeInTheDocument();
    // The link carries only federation_config_id; a bare UUID would tell the
    // operator nothing about which IdP is on the other end.
    expect(await screen.findByText("Okta")).toBeInTheDocument();
    expect(screen.getByText("okta|00u123")).toBeInTheDocument();
    expect(screen.getByText("alice@corp.example")).toBeInTheDocument();
  });

  it("falls back to the raw config id when the config is gone", async () => {
    asFederationAdmin();
    routeGet(
      defaults({
        [URLS.federationLinks]: federationLinks,
        [URLS.federationConfigs]: [],
      })
    );
    renderPage();
    expect(await screen.findByText("fc1")).toBeInTheDocument();
  });

  it("shows the empty state when nothing is linked", async () => {
    asFederationAdmin();
    routeGet(defaults({ [URLS.federationLinks]: [] }));
    renderPage();
    expect(
      await screen.findByText(
        "No external identity provider is linked to this user."
      )
    ).toBeInTheDocument();
  });

  it("unlinks by link id after confirmation", async () => {
    asFederationAdmin();
    routeGet(
      defaults({
        [URLS.federationLinks]: federationLinks,
        [URLS.federationConfigs]: federationConfigs,
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", {
        name: /Unlink federated identity okta\|00u123/,
      })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(
      within(confirm).getByRole("button", { name: "Unlink" })
    );

    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/federation-links/fl1")
    );
  });

  it("offers no unlink control without federation:delete", async () => {
    asFederationAdmin(["federation:list"]);
    routeGet(
      defaults({
        [URLS.federationLinks]: federationLinks,
        [URLS.federationConfigs]: federationConfigs,
      })
    );
    renderPage();

    expect(await screen.findByText("okta|00u123")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Unlink federated identity/ })
    ).not.toBeInTheDocument();
  });

  // U-2b: an administrator invites the user to link a provider; the user does
  // the linking. No subject is ever typed here.
  describe("invite to link", () => {
    const configs = [
      { id: "fc1", provider: "Okta", protocol: "OidcConnect", enabled: true },
      { id: "fc2", provider: "GitHub", protocol: "OAuth2", enabled: true },
      { id: "fc3", provider: "Corp SAML", protocol: "Saml", enabled: true },
    ];

    it("mails an invitation for a browser-linkable provider the user has not linked", async () => {
      asFederationAdmin(["federation:list", "users:update"]);
      routeGet(
        defaults({
          [URLS.federationLinks]: federationLinks,
          [URLS.federationConfigs]: configs,
        })
      );
      apiMock.post.mockResolvedValue(
        res({
          id: "inv1",
          user_id: "u1",
          federation_config_id: "fc2",
          expires_at: "2026-12-26T00:00:00Z",
          mail_sent: true,
        })
      );
      renderPage();

      await userEvent.click(await screen.findByRole("button", { name: /Invite to link/ }));
      const dialog = await screen.findByRole("dialog");
      const select = within(dialog).getByLabelText("Provider");
      // Okta is already linked and SAML cannot be linked in the browser.
      expect(within(select).getAllByRole("option").map((o) => o.textContent)).toEqual([
        "GitHub",
      ]);
      await userEvent.click(within(dialog).getByRole("button", { name: "Send invitation" }));

      await waitFor(() =>
        expect(apiMock.post).toHaveBeenCalledWith(
          "/api/v1/users/u1/federation-link-invitations",
          { federation_config_id: "fc2" }
        )
      );
      expect(await screen.findByText(/Invitation sent/)).toBeInTheDocument();
    });

    it("offers no invitation without users:update", async () => {
      asFederationAdmin(["federation:list"]);
      routeGet(
        defaults({
          [URLS.federationLinks]: [],
          [URLS.federationConfigs]: configs,
        })
      );
      renderPage();
      expect(
        await screen.findByText("No external identity provider is linked to this user.")
      ).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /Invite to link/ })).not.toBeInTheDocument();
    });
  });

  // U-1: the page never loaded the user's roles, so an assignment succeeded and
  // then showed nowhere on the page that made it.
  describe("role assignments list", () => {
    const direct = {
      role: { id: "r1", name: "Admin", is_global: true, created_at: "t" },
      resource_id: null,
      source: "direct",
    };
    const inherited = {
      role: { id: "r2", name: "Viewer", is_global: true, created_at: "t" },
      resource_id: null,
      source: "group",
      group_id: "g1",
      group_name: "Finance",
    };

    it("lists direct and group-inherited roles, unassign on direct rows only", async () => {
      routeGet(defaults({ "/api/v1/users/u1/roles": [direct, inherited] }));
      renderPage();
      expect(await screen.findByRole("button", { name: "Unassign Admin" })).toBeInTheDocument();
      expect(screen.getByText("Viewer")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Unassign Viewer" })).not.toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Finance" })).toHaveAttribute("href", "/groups/g1");
    });

    // U-bundle review L2: without groups:get the server omits the group's id
    // and name; the row still says the role comes through a group.
    it("renders a group row without a group name or link", async () => {
      const anonymous = {
        role: { id: "r3", name: "Approver", is_global: true, created_at: "t" },
        resource_id: null,
        source: "group",
      };
      routeGet(defaults({ "/api/v1/users/u1/roles": [anonymous] }));
      renderPage();
      expect(await screen.findByText("Approver")).toBeInTheDocument();
      expect(screen.getByText("via a group")).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: /undefined/ })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Unassign Approver" })).not.toBeInTheDocument();
    });

    it("shows the new role after an assignment", async () => {
      let assigned = false;
      apiMock.get.mockImplementation((url: string) => {
        const map: Record<string, unknown> = {
          ...defaults(),
          "/api/v1/users/u1/roles": assigned ? [direct] : [],
        };
        return Promise.resolve(res(url in map ? map[url] : []));
      });
      apiMock.post.mockImplementation(() => {
        assigned = true;
        return Promise.resolve(res(undefined));
      });
      renderPage();
      expect(await screen.findByText("No roles assigned to this user.")).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "Assign Role" }));
      const dialog = screen.getByRole("dialog");
      await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r1");
      await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
      expect(await screen.findByRole("button", { name: "Unassign Admin" })).toBeInTheDocument();
    });

    it("unassigns a direct role and refetches", async () => {
      let present = true;
      apiMock.get.mockImplementation((url: string) => {
        const map: Record<string, unknown> = {
          ...defaults(),
          "/api/v1/users/u1/roles": present ? [direct] : [],
        };
        return Promise.resolve(res(url in map ? map[url] : []));
      });
      apiMock.delete.mockImplementation(() => {
        present = false;
        return Promise.resolve(res(undefined));
      });
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: "Unassign Admin" }));
      const dialog = await screen.findByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
      await waitFor(() =>
        expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {})
      );
      expect(await screen.findByText("No roles assigned to this user.")).toBeInTheDocument();
    });

    it("shows the reason in the dialog when an unassign is refused", async () => {
      apiMock.get.mockImplementation((url: string) => {
        const map: Record<string, unknown> = { ...defaults(), "/api/v1/users/u1/roles": [direct] };
        return Promise.resolve(res(url in map ? map[url] : []));
      });
      apiMock.delete.mockRejectedValue({
        response: { status: 403, data: { message: "missing permission roles:unassign" } },
      });
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: "Unassign Admin" }));
      const dialog = await screen.findByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
      expect(
        await within(dialog).findByText("missing permission roles:unassign")
      ).toBeInTheDocument();
    });

    // S2-R6: 404 — the assignment was removed by somebody else.
    it("re-reads the list when the assignment is already gone", async () => {
      let present = true;
      apiMock.get.mockImplementation((url: string) => {
        const map: Record<string, unknown> = {
          ...defaults(),
          "/api/v1/users/u1/roles": present ? [direct] : [],
        };
        return Promise.resolve(res(url in map ? map[url] : []));
      });
      apiMock.delete.mockImplementation(() => {
        present = false;
        return Promise.reject({
          response: { status: 404, data: { error: "not_found", message: "Entity not found" } },
        });
      });
      const toastSpy = vi.fn();
      setToastDispatch(toastSpy);
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: "Unassign Admin" }));
      const dialog = await screen.findByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
      expect(await screen.findByText("No roles assigned to this user.")).toBeInTheDocument();
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      expect(toastSpy).toHaveBeenCalledWith({ description: ASSIGNMENT_GONE });
    });
  });

  describe("dialogs and refusals", () => {
    const configs = [
      { id: "fc1", provider: "Okta", protocol: "OidcConnect", enabled: true },
      { id: "fc2", provider: "GitHub", protocol: "OAuth2", enabled: true },
    ];
    const direct = {
      role: { id: "r1", name: "Admin", is_global: true, created_at: "t" },
      resource_id: null,
      source: "direct",
    };

    async function openInvite() {
      asFederationAdmin(["federation:list", "users:update"]);
      routeGet(defaults({ [URLS.federationLinks]: [], [URLS.federationConfigs]: configs }));
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: /Invite to link/ }));
      return screen.findByRole("dialog");
    }

    it("sends the provider the operator switched the invitation to", async () => {
      const dialog = await openInvite();
      apiMock.post.mockResolvedValue(
        res({ id: "i", user_id: "u1", federation_config_id: "fc2", expires_at: "2026-12-26T00:00:00Z", mail_sent: true }),
      );
      await userEvent.selectOptions(within(dialog).getByLabelText("Provider"), "fc2");
      await userEvent.click(within(dialog).getByRole("button", { name: "Send invitation" }));
      await waitFor(() =>
        expect(apiMock.post).toHaveBeenCalledWith(
          "/api/v1/users/u1/federation-link-invitations",
          { federation_config_id: "fc2" },
        ),
      );
    });

    it("says the user already has the provider linked on a 409", async () => {
      const dialog = await openInvite();
      apiMock.post.mockRejectedValue({
        isAxiosError: true,
        response: { status: 409, data: { error: "conflict", message: "x" } },
      });
      await userEvent.click(within(dialog).getByRole("button", { name: "Send invitation" }));
      expect(await within(dialog).findByText(/already has that provider linked/)).toBeInTheDocument();
    });

    it("uses the server's sentence for any other invitation failure", async () => {
      const dialog = await openInvite();
      apiMock.post.mockRejectedValue({
        isAxiosError: true,
        response: { status: 403, data: { error: "forbidden", message: "Not allowed here" } },
      });
      await userEvent.click(within(dialog).getByRole("button", { name: "Send invitation" }));
      expect(await within(dialog).findByText(/Not allowed here/)).toBeInTheDocument();
    });

    it("warns when the invitation was created but no mail could be sent", async () => {
      const dialog = await openInvite();
      apiMock.post.mockResolvedValue(
        res({ id: "i", user_id: "u1", federation_config_id: "fc1", expires_at: "2026-12-26T00:00:00Z", mail_sent: false }),
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Send invitation" }));
      expect(await screen.findByText(/no mail could be sent/)).toBeInTheDocument();
    });

    it("closes the invitation dialog on Cancel without sending", async () => {
      const dialog = await openInvite();
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("edits the display name and closes the edit dialog on Cancel", async () => {
      routeGet(defaults());
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
      const dialog = screen.getByRole("dialog");
      const name = within(dialog).getByLabelText("Display Name");
      await userEvent.clear(name);
      await userEvent.type(name, "Alice B");
      expect(name).toHaveValue("Alice B");
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(apiMock.put).not.toHaveBeenCalled();
    });

    it("dismisses the MFA-method, reset-MFA and unlink confirmations without acting", async () => {
      asFederationAdmin();
      routeGet(
        defaults({
          [URLS.federationLinks]: federationLinks,
          [URLS.federationConfigs]: federationConfigs,
        }),
      );
      renderPage();
      const targets: Array<[RegExp | string]> = [
        ["Remove Authenticator"],
        [/Reset MFA/],
        [/Unlink federated identity okta\|00u123/],
      ];
      for (const [name] of targets) {
        await userEvent.click(await screen.findByRole("button", { name }));
        const dialog = await screen.findByRole("dialog");
        await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
        await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      }
      expect(apiMock.delete).not.toHaveBeenCalled();
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("dismisses the unassign confirmation without acting", async () => {
      routeGet(defaults({ "/api/v1/users/u1/roles": [direct] }));
      renderPage();
      await userEvent.click(await screen.findByRole("button", { name: "Unassign Admin" }));
      const dialog = await screen.findByRole("dialog");
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(apiMock.delete).not.toHaveBeenCalled();
    });
  });
});

describe("UserDetailPage — one role on several scopes (RS-1)", () => {
  const viewer = { id: "r2", name: "Viewer", is_global: false, created_at: "t" };
  const resources = {
    "/api/v1/resources": [
      { id: "res1", name: "Billing", created_at: "t" },
      { id: "res2", name: "Reports", created_at: "t" },
    ],
  };
  const rows = (...held: object[]) =>
    defaults({ ...resources, "/api/v1/users/u1/roles": held });
  const direct = (resource_id: string | null) => ({
    role: viewer,
    resource_id,
    source: "direct",
  });

  async function openFor(role: string) {
    await userEvent.click(await screen.findByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(await within(dialog).findByLabelText("Role"), role);
    await within(dialog).findByRole("option", { name: /Reports/ });
    return dialog;
  }

  it("assigns a held role on a second scope, with the held one disabled", async () => {
    routeGet(rows(direct("res1")));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findAllByText("Viewer");
    const dialog = await openFor("r2");
    expect(
      within(dialog).getByRole("option", { name: "Billing (already assigned)" })
    ).toBeDisabled();
    expect(within(dialog).getByRole("option", { name: /Tenant-wide/ })).toBeEnabled();
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res2");
    expect(within(dialog).queryByRole("note")).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r2/users", {
        user_id: "u1",
        resource_id: "res2",
      })
    );
  });

  it("refuses the taken unscoped default, and hints on a scoped one under it", async () => {
    routeGet(rows(direct(null)));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findAllByText("Viewer");
    const dialog = await openFor("r2");
    expect(
      within(dialog).getByRole("option", { name: /Tenant-wide.*already assigned/ })
    ).toBeDisabled();
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "This user already has this role on the selected scope."
    );
    expect(apiMock.post).not.toHaveBeenCalled();

    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    expect(within(dialog).getByRole("note")).toHaveTextContent(/adds nothing unless a deny/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
  });

  it("does not block a direct assignment of a role inherited through a group", async () => {
    routeGet(rows({ role: viewer, resource_id: "res1", source: "group", group_id: "g1" }));
    renderPage();
    await screen.findAllByText("Viewer");
    const dialog = await openFor("r2");
    expect(within(dialog).getByRole("option", { name: "Billing" })).toBeEnabled();
  });

  it("removes the chosen one of two rows of a role", async () => {
    routeGet(rows(direct("res1"), direct("res2")));
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    expect(
      await screen.findByRole("button", { name: "Unassign Viewer under Billing" })
    ).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "Unassign Viewer under Reports" })
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent(/under "Reports"/);
    expect(dialog).toHaveTextContent(/other assignments of this role are left alone/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r2/users/u1", {
        params: { resource_id: "res2" },
      })
    );
    expect(apiMock.delete).toHaveBeenCalledTimes(1);
  });
});
