import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

const navigate = vi.fn();
vi.mock("react-router", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-router")>();
  return { ...actual, useNavigate: () => navigate };
});

import { OrganizationsPage } from "./OrganizationsPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore } from "@/stores/auth";

const orgs = [
  {
    id: "o1",
    name: "Acme Corp",
    slug: "acme-corp",
    metadata: { description: "Widgets Inc" },
    created_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "o2",
    name: "Beta LLC",
    slug: "beta-llc",
    created_at: "2026-01-02T00:00:00Z",
  },
];


/**
 * Sign in as the organization's own administrator.
 *
 * Every control on this page — creating an organization, editing one, deleting
 * one — is refused by the server to a principal that does not live in the
 * organization's reserved tenant, so the page no longer renders them to one.
 * A test that did not say who it was would be exercising a tenant
 * administrator, for whom the buttons correctly do not exist.
 *
 * `organization_level` alone is what makes it one; the absent
 * `reachable_tenant_ids` is what makes it an unrestricted one. See
 * `lib/grantReach`'s `useCanActOnOrganization`.
 */
function signInAsOrganizationAdmin() {
  useAuthStore.setState({
    user: {
      id: "u1",
      username: "org-admin",
      email: "org-admin@acme.test",
      permissions: ["*"],
      tenant_id: "org-tenant",
      principal_tenant_id: "org-tenant",
      org_id: "o1",
      organization_level: true,
    },
    isAuthenticated: true,
    isInitializing: false,
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  signInAsOrganizationAdmin();
});

describe("OrganizationsPage", () => {
  it("renders the fetched organizations with slug and description", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    expect(screen.getByText("acme-corp")).toBeInTheDocument();
    expect(screen.getByText("Widgets Inc")).toBeInTheDocument();
    expect(screen.getByText("Beta LLC")).toBeInTheDocument();
    expect(screen.getByText("beta-llc")).toBeInTheDocument();
  });

  it("navigates to organization detail when its name is clicked", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Acme Corp" }));
    expect(navigate).toHaveBeenCalledWith("/organizations/o1");
  });

  it("auto-generates the slug from the name while typing", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "My New Org");
    expect(within(dialog).getByLabelText("Slug *")).toHaveValue("my-new-org");
  });

  it("validates that name and slug are required before creating", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    // Whitespace satisfies the native `required` attribute on both fields but
    // trims to empty, exercising the JS-level validation branch. Typing into
    // Name would auto-slugify to "", so type into Slug directly afterward.
    await userEvent.type(within(dialog).getByLabelText("Name *"), "   ");
    await userEvent.type(within(dialog).getByLabelText("Slug *"), "   ");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Name and slug are required.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("creates an organization with a description and refetches", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.post.mockResolvedValue(
      res({ id: "o3", name: "Gamma", slug: "gamma", created_at: "t" })
    );
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Gamma");
    await userEvent.type(within(dialog).getByLabelText("Description"), "Third org");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/organizations", {
        name: "Gamma",
        slug: "gamma",
        metadata: { description: "Third org" },
      })
    );
    // Dialog closes on success.
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("creates an organization without a description (metadata undefined)", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.post.mockResolvedValue(
      res({ id: "o3", name: "Delta", slug: "delta", created_at: "t" })
    );
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Delta");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/organizations", {
        name: "Delta",
        slug: "delta",
        metadata: undefined,
      })
    );
  });

  it("surfaces a create error from the service", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.post.mockRejectedValue(new Error("Slug already exists"));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Dup");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Slug already exists")).toBeInTheDocument();
  });

  // H-105: the refusal names who may do it, so it is shown as the server words it.
  it("says who may create an organization, and shows the server's refusal", async () => {
    const refusal =
      "authorization denied: only a deployment operator may create an organization: the " +
      "account created at bootstrap, or an account whose user ID is listed in " +
      "AXIAM__DEPLOYMENT_OPERATORS (this account: 0190b7a2-6f4e-7c1d-9a3b-5e8f2d4c6b7a)";
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      message: "Request failed with status code 403",
      response: {
        status: 403,
        data: { error: "authorization_denied", message: refusal },
      },
    });
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Only a deployment operator can create/)).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Beta");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await screen.findByText(refusal)).toBeInTheDocument();
  });

  it("edits an existing organization, pre-filling from metadata", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.put.mockResolvedValue(res({ ...orgs[0], name: "Acme Corp 2" }));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Acme Corp" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Name *")).toHaveValue("Acme Corp");
    expect(within(dialog).getByLabelText("Slug *")).toHaveValue("acme-corp");
    expect(within(dialog).getByLabelText("Description")).toHaveValue("Widgets Inc");

    const nameField = within(dialog).getByLabelText("Name *");
    await userEvent.clear(nameField);
    await userEvent.type(nameField, "Acme Corp 2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/organizations/o1", {
        name: "Acme Corp 2",
        slug: "acme-corp-2",
        metadata: { description: "Widgets Inc" },
      })
    );
  });

  it("surfaces an edit error from the service", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.put.mockRejectedValue(new Error("Failed to update"));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Acme Corp" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    expect(await screen.findByText("Failed to update")).toBeInTheDocument();
  });

  it("deletes an organization after confirmation", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.delete.mockResolvedValue(res(undefined));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Delete Acme Corp" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Acme Corp/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/organizations/o1"));
  });

  it("shows the server's refusal when the organization still has tenants", async () => {
    // SB-13 (N2, D-2): the delete is refused `409` while a tenant is left.
    apiMock.get.mockResolvedValue(res(orgs));
    apiMock.delete.mockRejectedValue({
      response: {
        status: 409,
        data: {
          error: "conflict",
          message: "this organization still has tenants. Delete each tenant first",
        },
      },
    });
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Delete Acme Corp" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      /still has tenants/
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("shows the empty state when there are no organizations", async () => {
    apiMock.get.mockResolvedValue(res([]));
    renderWithProviders(<OrganizationsPage />);
    expect(
      await screen.findByText(/No organizations yet. Create your first one./)
    ).toBeInTheDocument();
  });

  it("offers no organization controls to a tenant administrator", async () => {
    // The reported defect: a tenant's `super-admin` holds the whole permission
    // registry — `organizations:create` included — so no permission check would
    // have hidden anything. `require_organization_principal` refuses it anyway,
    // on the basis of where the account lives, and the page now agrees.
    useAuthStore.setState({
      user: {
        id: "u2",
        username: "tenant-admin",
        email: "tenant-admin@acme.test",
        permissions: ["*"],
        tenant_id: "t1",
        principal_tenant_id: "t1",
        org_id: "o1",
        organization_level: false,
      },
      isAuthenticated: true,
      isInitializing: false,
    });
    apiMock.get.mockResolvedValue(res(orgs));

    renderWithProviders(<OrganizationsPage />);

    // The list still renders — reading is not what was refused.
    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /new organization/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /edit acme corp/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /delete acme corp/i }),
    ).not.toBeInTheDocument();
  });

  it("offers no organization controls to a tenant-restricted organization principal", async () => {
    useAuthStore.setState({
      user: {
        id: "u3",
        username: "alpha-admin",
        email: "alpha-admin@acme.test",
        permissions: ["organizations:list", "organizations:create"],
        tenant_id: "org-tenant",
        principal_tenant_id: "org-tenant",
        org_id: "o1",
        organization_level: true,
        reachable_tenant_ids: ["t-alpha"],
      },
      isAuthenticated: true,
      isInitializing: false,
    });
    apiMock.get.mockResolvedValue(res(orgs));

    renderWithProviders(<OrganizationsPage />);

    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /new organization/i }),
    ).not.toBeInTheDocument();
  });

  it("refuses an edit with a blank name before sending anything", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Acme Corp" }));
    const dialog = screen.getByRole("dialog");
    // Whitespace passes the native `required` check but trims to empty.
    const name = within(dialog).getByLabelText("Name *");
    await userEvent.clear(name);
    await userEvent.type(name, "   ");
    await userEvent.clear(within(dialog).getByLabelText("Slug *"));
    await userEvent.type(within(dialog).getByLabelText("Slug *"), "   ");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    expect(await within(dialog).findByText("Name and slug are required.")).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("closes the create and edit dialogs on Cancel without sending", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);
    await userEvent.click(await screen.findByRole("button", { name: /New Organization/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    await userEvent.click(await screen.findByRole("button", { name: "Edit Acme Corp" }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    await userEvent.click(await screen.findByRole("button", { name: /Delete Acme Corp/ }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(apiMock.put).not.toHaveBeenCalled();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it("lists another organization without a link or controls, and says why", async () => {
    apiMock.get.mockResolvedValue(res(orgs));
    renderWithProviders(<OrganizationsPage />);

    expect(await screen.findByText("Beta LLC")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Beta LLC" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit Beta LLC" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete Beta LLC" })).not.toBeInTheDocument();
    expect(
      screen.getByText(/can be opened or changed only by an account of its own/),
    ).toBeInTheDocument();
    // The caller's own organization keeps both.
    expect(screen.getByRole("button", { name: "Acme Corp" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit Acme Corp" })).toBeInTheDocument();
  });

  it("says nothing about other organizations when only the own one is listed", async () => {
    apiMock.get.mockResolvedValue(res([orgs[0]]));
    renderWithProviders(<OrganizationsPage />);

    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    expect(screen.queryByText(/can be opened or changed only by/)).not.toBeInTheDocument();
  });
});
