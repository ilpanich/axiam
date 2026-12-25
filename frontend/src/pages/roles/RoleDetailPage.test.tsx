import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { RoleDetailPage } from "./RoleDetailPage";
import { makeClient } from "@/test/renderWithProviders";
import { ASSIGNMENT_GONE } from "@/lib/assignmentText";
import { setToastDispatch } from "@/hooks/useToast";
import { useAuthStore } from "@/stores/auth";

const role = {
  id: "r1",
  name: "Editor",
  description: "Can edit things",
  is_global: false,
  created_at: "2026-01-01T00:00:00Z",
};

const grants = [
  {
    permission: { id: "p1", action: "read", description: "Read stuff", created_at: "2026-01-01T00:00:00Z" },
    scope_ids: [],
  },
];

const resources = [
  { id: "res1", name: "Billing", created_at: "t" },
  { id: "res2", name: "Reports", created_at: "t" },
];

const billingScopes = [
  { id: "sc1", tenant_id: "t1", resource_id: "res1", name: "invoices", description: "", created_at: "t", updated_at: "t" },
  { id: "sc2", tenant_id: "t1", resource_id: "res1", name: "refunds", description: "", created_at: "t", updated_at: "t" },
];

const allPermissions = [
  { id: "p1", action: "read", description: "Read stuff", created_at: "2026-01-01T00:00:00Z" },
  { id: "p2", action: "write", description: "Write stuff", created_at: "2026-01-01T00:00:00Z" },
];

const users = [
  {
    id: "u1",
    username: "alice",
    email: "alice@x.io",
    display_name: "Alice A",
    mfa_enabled: false,
    email_verified: true,
    created_at: "t",
    updated_at: "t",
    status: "Active",
    is_locked: false,
    locked_until: null,
    failed_login_attempts: 0,
  },
];

const groups = [{ id: "g1", name: "Admins", created_at: "t" }];

/**
 * `GET /roles/{id}/users` and `.../groups` return assignment rows: the subject
 * plus the resource the grant is scoped to. `resource_id: null` is a global
 * assignment — what every row was before the scope became visible.
 */
const assignedUsers = [{ user: users[0], resource_id: null }];
const assignedGroups = [{ group: groups[0], resource_id: null }];

const serviceAccounts = [
  { id: "sa1", name: "ingest-worker", client_id: "sa_abc", status: "Active" },
];
const assignedServiceAccounts = [
  { service_account: serviceAccounts[0], resource_id: null },
];

const URLS = {
  role: "/api/v1/roles/r1",
  perms: "/api/v1/roles/r1/permissions",
  users: "/api/v1/roles/r1/users",
  groups: "/api/v1/roles/r1/groups",
  serviceAccounts: "/api/v1/roles/r1/service-accounts",
  allServiceAccounts: "/api/v1/service-accounts",
  allPerms: "/api/v1/permissions",
  allGroups: "/api/v1/groups",
  resources: "/api/v1/resources",
  billingScopes: "/api/v1/resources/res1/scopes",
};

function routeGet(map: Record<string, unknown>) {
  apiMock.get.mockImplementation((url: string) => {
    if (url in map) return Promise.resolve(res(map[url]));
    if (url.startsWith("/api/v1/users?"))
      return Promise.resolve(res({ items: users, total: 1, offset: 0, limit: 20 }));
    return Promise.resolve(res([]));
  });
}

function defaultData(overrides: Record<string, unknown> = {}) {
  return {
    [URLS.role]: role,
    [URLS.perms]: grants,
    [URLS.users]: assignedUsers,
    [URLS.groups]: assignedGroups,
    [URLS.allPerms]: allPermissions,
    [URLS.allGroups]: groups,
    [URLS.serviceAccounts]: assignedServiceAccounts,
    [URLS.allServiceAccounts]: serviceAccounts,
    [URLS.resources]: resources,
    [URLS.billingScopes]: billingScopes,
    ...overrides,
  };
}

/** For the tests that assign: a held scope is not offered a second time. */
const nothingAssigned = {
  [URLS.users]: [],
  [URLS.groups]: [],
  [URLS.serviceAccounts]: [],
};

function renderPage() {
  const client = makeClient();
  const router = createMemoryRouter(
    [{ path: "/roles/:roleId", element: <RoleDetailPage /> }],
    { initialEntries: ["/roles/r1"] }
  );
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("RoleDetailPage", () => {
  it("shows an error state when the role fails to load", async () => {
    apiMock.get.mockImplementation((url: string) => {
      if (url === URLS.role) return Promise.reject(new Error("nope"));
      return Promise.resolve(res([]));
    });
    renderPage();
    expect(
      await screen.findByText("Role not found or failed to load.")
    ).toBeInTheDocument();
  });

  it("renders role info, granted permissions and assigned users", async () => {
    routeGet(defaultData());
    renderPage();
    expect(await screen.findByText("Editor")).toBeInTheDocument();
    expect(screen.getByText("Can edit things")).toBeInTheDocument();
    expect(screen.getByText("Tenant")).toBeInTheDocument();
    expect(await screen.findByText("read")).toBeInTheDocument();
    expect(await screen.findByText("Alice A")).toBeInTheDocument();
    expect(screen.getByText("alice@x.io")).toBeInTheDocument();
  });

  it("edits the role and submits the update", async () => {
    routeGet(defaultData());
    apiMock.put.mockResolvedValue(res({ ...role, name: "Editor 2" }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Name *")).toHaveValue("Editor");
    const name = within(dialog).getByLabelText("Name *");
    await userEvent.clear(name);
    await userEvent.type(name, "Editor 2");
    const desc = within(dialog).getByLabelText("Description");
    await userEvent.clear(desc);
    await userEvent.type(desc, "New desc");
    await userEvent.click(within(dialog).getByLabelText("Global role"));
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(URLS.role, {
        name: "Editor 2",
        description: "New desc",
        is_global: true,
      })
    );
  });

  it("closes the edit dialog on cancel without saving", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("keeps the grant dialog open when granting fails", async () => {
    routeGet(defaultData());
    apiMock.post.mockRejectedValue(new Error("grant failed"));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");
    await userEvent.click(within(dialog).getByRole("button", { name: "Grant" }));
    await waitFor(() => expect(apiMock.post).toHaveBeenCalled());
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("surfaces an assign-group error from the service", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockRejectedValue(new Error("Assign failed"));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Group"), "g1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(await screen.findByText("Assign failed")).toBeInTheDocument();
  });

  it("still calls the API when an unassign fails (error is toasted)", async () => {
    routeGet(defaultData());
    apiMock.delete.mockRejectedValue(new Error("boom"));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Unassign alice" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {})
    );
  });

  it("validates a blank name when editing", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.clear(within(dialog).getByLabelText("Name *"));
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Name is required.")).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("surfaces an edit error from the service", async () => {
    routeGet(defaultData());
    apiMock.put.mockRejectedValue(new Error("Update failed"));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    expect(await screen.findByText("Update failed")).toBeInTheDocument();
  });

  it("revokes a granted permission after confirmation", async () => {
    routeGet(defaultData());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Revoke read" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Revoke Permission/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/permissions/p1")
    );
  });

  it("grants a permission from the grant dialog", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    // p1 is already granted; p2 has a Grant button.
    expect(await within(dialog).findByText("Granted")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Grant" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.perms, {
        permission_id: "p2",
        effect: "allow",
        scope_ids: [],
      })
    );
  });

  // ─── C4 — scope-constrained grants ───────────────────────────────────────

  it("grants with the wildcard until a resource's scopes are picked", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");

    // Unscoped is the default and the pre-C4 behaviour.
    expect(within(dialog).getByLabelText("Limit to scopes (optional)")).toHaveValue("");

    await userEvent.selectOptions(
      within(dialog).getByLabelText("Limit to scopes (optional)"),
      "res1"
    );
    await userEvent.click(await within(dialog).findByLabelText("invoices"));
    await userEvent.click(within(dialog).getByRole("button", { name: "Grant" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.perms, {
        permission_id: "p2",
        effect: "allow",
        scope_ids: ["sc1"],
      })
    );
  });

  it("warns that a scoped deny only masks the scopes it names", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");

    await userEvent.click(within(dialog).getByRole("radio", { name: "Deny" }));
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Limit to scopes (optional)"),
      "res1"
    );
    await userEvent.click(await within(dialog).findByLabelText("refunds"));

    expect(
      await within(dialog).findByText(/masks only the scopes you name/)
    ).toBeInTheDocument();
  });

  it("names the scopes a granted permission is constrained to", async () => {
    // The reported bug: "if a permission is scoped there is no way to see which
    // are the scopes... it just shows a chip with a filter icon and the count".
    // The only route to the answer was opening the resource, listing its scopes
    // and matching UUIDs by eye — for a fact the row itself is about.
    routeGet(
      defaultData({
        [URLS.perms]: [
          {
            permission: allPermissions[0],
            scope_ids: ["sc1", "sc2"],
            effect: "allow",
            scopes: [
              { id: "sc1", name: "invoices", resource_id: "res1" },
              { id: "sc2", name: "reports", resource_id: "res1" },
            ],
          },
        ],
      })
    );
    renderPage();
    expect(await screen.findByText("invoices")).toBeInTheDocument();
    expect(screen.getByText("reports")).toBeInTheDocument();
  });

  it("collapses a long scope list behind a +N chip that still carries the names", async () => {
    // Rendering a dozen names inline would push the description column off the
    // row; the information still has to be reachable without leaving the page.
    routeGet(
      defaultData({
        [URLS.perms]: [
          {
            permission: allPermissions[0],
            scope_ids: ["sc1", "sc2", "sc3", "sc4", "sc5"],
            effect: "allow",
            scopes: [
              { id: "sc1", name: "invoices", resource_id: "res1" },
              { id: "sc2", name: "reports", resource_id: "res1" },
              { id: "sc3", name: "ledgers", resource_id: "res1" },
              { id: "sc4", name: "refunds", resource_id: "res1" },
              { id: "sc5", name: "disputes", resource_id: "res1" },
            ],
          },
        ],
      })
    );
    renderPage();
    expect(await screen.findByText("invoices")).toBeInTheDocument();
    expect(screen.getByText("ledgers")).toBeInTheDocument();
    const more = screen.getByText("+2 more");
    expect(more).toBeInTheDocument();
    expect(more).toHaveAttribute("title", "refunds, disputes");
  });

  it("falls back to the count when the server resolved no scope names", async () => {
    // An older server, or every named scope since deleted. Showing nothing
    // would make a scoped grant look like a wildcard, which overstates what it
    // allows — and, for a deny, what it masks.
    routeGet(
      defaultData({
        [URLS.perms]: [
          {
            permission: allPermissions[0],
            scope_ids: ["sc1", "sc2"],
            effect: "allow",
          },
        ],
      })
    );
    renderPage();
    expect(await screen.findByText("2 scopes")).toBeInTheDocument();
  });

  it("says nothing about scopes for an unscoped grant", async () => {
    routeGet(
      defaultData({
        [URLS.perms]: [
          { permission: allPermissions[0], scope_ids: [], effect: "allow" },
        ],
      })
    );
    renderPage();
    await screen.findByText(allPermissions[0].action);
    expect(screen.queryByText(/scope/)).not.toBeInTheDocument();
  });

  // ─── B1/C4 — deny-override in the editor ─────────────────────────────────

  it("writes a deny rule when the deny effect is selected", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");

    await userEvent.click(within(dialog).getByRole("radio", { name: "Deny" }));
    // The action verb follows the effect: "Grant" for a rule that denies would
    // be actively misleading.
    await userEvent.click(within(dialog).getByRole("button", { name: "Deny" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.perms, {
        permission_id: "p2",
        effect: "deny",
        scope_ids: [],
      })
    );
  });

  it("warns that a deny cannot be undone by adding an allow", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");

    // Nothing is said while the (default) allow effect is selected...
    expect(within(dialog).queryByRole("note")).not.toBeInTheDocument();

    await userEvent.click(within(dialog).getByRole("radio", { name: "Deny" }));

    // ...but deny changes what every other rule means, so it says so.
    const note = await within(dialog).findByRole("note");
    expect(note).toHaveTextContent(/overrides/i);
    expect(note).toHaveTextContent(/lower in the resource tree/i);
  });

  it("defaults the effect to allow", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");

    expect(within(dialog).getByRole("radio", { name: "Allow" })).toHaveAttribute(
      "aria-checked",
      "true"
    );
    expect(within(dialog).getByRole("radio", { name: "Deny" })).toHaveAttribute(
      "aria-checked",
      "false"
    );
  });

  it("filters permissions in the grant dialog", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Grant Permission/ }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByText("Granted");
    await userEvent.type(screen.getByLabelText("Filter permissions"), "nomatch");
    expect(await screen.findByText("No permissions found.")).toBeInTheDocument();
  });

  it("switches to the groups assignment tab and lists groups", async () => {
    routeGet(defaultData());
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    expect(await screen.findByText("Admins")).toBeInTheDocument();
  });

  it("unassigns a user after confirmation", async () => {
    routeGet(defaultData());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Unassign alice" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Unassign User/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {})
    );
  });

  it("unassigns a group after confirmation", async () => {
    routeGet(defaultData());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(await screen.findByRole("button", { name: "Unassign group Admins" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {})
    );
  });

  it("validates group selection then assigns a group", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    const dialog = screen.getByRole("dialog");
    // Submit with nothing selected -> validation error.
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    expect(await screen.findByText("Please select a group.")).toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByLabelText("Group"), "g1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.groups, { group_id: "g1" })
    );
  });

  it("assigns a user via the user search dialog", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.users, { user_id: "u1" })
    );
  });

  // ─── Resource-scoped assignments ────────────────────────────────────────────
  //
  // Until the server returned `resource_id` on its assignment reads, every row
  // here rendered as if it were global and the revoke button could not work on
  // a scoped grant: `DELETE …` without the parameter matches the null-scope
  // edge, so the request succeeded and removed nothing.

  it("badges a global assignment as global and a scoped one with its resource", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1" }],
        [URLS.groups]: [{ group: groups[0], resource_id: null }],
      })
    );
    renderPage();

    const userRow = (await screen.findByText("Alice A")).closest("li")!;
    // The resource name, resolved from /resources — not the raw id.
    expect(within(userRow).getByText("Billing")).toBeInTheDocument();
    expect(within(userRow).queryByText("Global")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    const groupRow = (await screen.findByText("Admins")).closest("li")!;
    expect(within(groupRow).getByText("Tenant-wide")).toBeInTheDocument();
  });

  it("falls back to the resource id when the resource is not in the list", async () => {
    // Deleted, or not visible to this admin. Anything but "Global": claiming a
    // scoped grant applies everywhere is the one wrong answer.
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res-gone" }],
      })
    );
    renderPage();
    const row = (await screen.findByText("Alice A")).closest("li")!;
    expect(within(row).getByText("res-gone")).toBeInTheDocument();
    expect(within(row).queryByText("Global")).not.toBeInTheDocument();
  });

  it("sends the resource_id back when unassigning a scoped user assignment", async () => {
    routeGet(
      defaultData({ [URLS.users]: [{ user: users[0], resource_id: "res1" }] })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Unassign alice" }));
    const dialog = screen.getByRole("dialog");
    // The confirm text names the resource, so an admin is not asked to approve
    // "remove this role" when only one scope of it is going away.
    expect(within(dialog).getByText(/Billing/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/users/u1", {
        params: { resource_id: "res1" },
      })
    );
  });

  it("sends the resource_id back when unassigning a scoped group assignment", async () => {
    routeGet(
      defaultData({ [URLS.groups]: [{ group: groups[0], resource_id: "res2" }] })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign group Admins" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {
        params: { resource_id: "res2" },
      })
    );
  });

  it("assigns a user scoped to the resource picked in the dialog", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.users, {
        user_id: "u1",
        resource_id: "res1",
      })
    );
  });

  it("assigns a group scoped to the resource picked in the dialog", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Group"),
      "g1"
    );
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.groups, {
        group_id: "g1",
        resource_id: "res2",
      })
    );
  });

  it("leaves the scope picker on global by default", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));
    // An admin who ignores the new field gets exactly the old behaviour.
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.users, { user_id: "u1" })
    );
  });

  it("shows the empty assignment states when nothing is assigned", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [],
        [URLS.groups]: [],
        [URLS.serviceAccounts]: [],
      })
    );
    renderPage();
    expect(
      await screen.findByText(/No users assigned/)
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    expect(await screen.findByText(/No groups assigned/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "service accounts" }));
    expect(
      await screen.findByText(/No service accounts assigned/)
    ).toBeInTheDocument();
  });

  it("lists the service accounts holding this role", async () => {
    // A service account is a principal like any other, and the engine has always
    // treated it as one — there was simply no way to create or see the grant.
    routeGet(defaultData());
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    expect(await screen.findByText("ingest-worker")).toBeInTheDocument();
    expect(screen.getByText("sa_abc")).toBeInTheDocument();
  });

  it("assigns the role to a service account", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      screen.getByRole("button", { name: /Assign Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Service account"),
      "sa1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.serviceAccounts, {
        service_account_id: "sa1",
      })
    );
  });

  it("refuses to assign without a service account selected", async () => {
    routeGet(defaultData());
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      screen.getByRole("button", { name: /Assign Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));

    expect(
      await screen.findByText("Please select a service account.")
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("surfaces the server's refusal verbatim when the grant already exists", async () => {
    // A refusal that is not the duplicate `409` is the server's own sentence.
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockRejectedValue(new Error("already holds this role"));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      screen.getByRole("button", { name: /Assign Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Service account"),
      "sa1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));

    expect(await screen.findByText("already holds this role")).toBeInTheDocument();
  });

  it("unassigns a service account, carrying no scope for a global grant", async () => {
    routeGet(defaultData());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      await screen.findByRole("button", {
        name: "Unassign service account ingest-worker",
      })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(within(confirm).getByRole("button", { name: "Delete" }));

    // No `resource_id` param: that is what removes the GLOBAL grant. Sending an
    // empty one matches neither it nor a scoped assignment.
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith(
        "/api/v1/roles/r1/service-accounts/sa1",
        {}
      )
    );
  });
});

// ─── Dismissal, and what a refused unassignment looks like ────────────────────
//
// Every dialog on this page can be walked away from, and each of them resets
// its own state on the way out — a scope picker or a half-typed search left
// behind is a grant the next operator did not mean to make. The unassign
// mutations, meanwhile, are the only writes here whose failure is reported by
// toast rather than inline, so a swallowed rejection reads as a click that did
// nothing.

describe("RoleDetailPage — dismissal and refused writes", () => {
  afterEach(() => {
    setToastDispatch(null);
  });

  it("forgets the permission search when the grant dialog is dismissed", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: /Grant Permission/ })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.type(
      within(dialog).getByLabelText("Filter permissions"),
      "write"
    );
    // This dialog grants on click and has no submit button, so the only way
    // out is the close control in its header.
    await userEvent.click(
      within(dialog).getByRole("button", { name: "Close dialog" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(screen.getByRole("button", { name: /Grant Permission/ }));
    expect(
      within(screen.getByRole("dialog")).getByLabelText("Filter permissions")
    ).toHaveValue("");
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("forgets the chosen group when the assign-group dialog is dismissed", async () => {
    routeGet(defaultData());
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    let dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Group"), "g1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Group")).toHaveValue("");
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("forgets the chosen service account when that dialog is dismissed", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      screen.getByRole("button", { name: /Assign Service Account/ })
    );
    let dialog = await screen.findByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Service account"),
      "sa1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(
      screen.getByRole("button", { name: /Assign Service Account/ })
    );
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("Service account")).toHaveValue("");
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("closes the assign-user dialog without assigning", async () => {
    routeGet(defaultData());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Done" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("cancels each confirmation without writing anything", async () => {
    routeGet(defaultData());
    renderPage();

    for (const open of ["Revoke read", "Unassign alice"]) {
      await userEvent.click(await screen.findByRole("button", { name: open }));
      await userEvent.click(
        within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
      );
      await waitFor(() =>
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
      );
    }

    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign group Admins" })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(screen.getByRole("button", { name: "service accounts" }));
    await userEvent.click(
      await screen.findByRole("button", {
        name: "Unassign service account ingest-worker",
      })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it("toasts the server's reason when unassigning a user is refused", async () => {
    routeGet(defaultData());
    apiMock.delete.mockRejectedValue({
      response: {
        status: 409,
        data: { message: "Role is required by an active session policy" },
      },
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();

    await userEvent.click(await screen.findByRole("button", { name: "Unassign alice" }));
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "Role is required by an active session policy",
        variant: "destructive",
      })
    );
  });

  it("toasts the server's reason when unassigning a group is refused", async () => {
    routeGet(defaultData());
    apiMock.delete.mockRejectedValue({
      response: { status: 403, data: { message: "Not permitted on this role" } },
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();

    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign group Admins" })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "Not permitted on this role",
        variant: "destructive",
      })
    );
  });

  it("toasts the server's reason when unassigning a service account is refused", async () => {
    routeGet(defaultData());
    apiMock.delete.mockRejectedValue({
      response: { status: 403, data: { message: "Machine grant is managed elsewhere" } },
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: "service accounts" })
    );
    await userEvent.click(
      await screen.findByRole("button", {
        name: "Unassign service account ingest-worker",
      })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "Machine grant is managed elsewhere",
        variant: "destructive",
      })
    );
  });

  // S2-R6: 404 — somebody else removed the assignment first.
  it.each([
    ["users", "Unassign alice", URLS.users],
    ["groups", "Unassign group Admins", URLS.groups],
    ["service accounts", "Unassign service account ingest-worker", URLS.serviceAccounts],
  ])("re-reads the %s when the assignment is already gone", async (tab, button, url) => {
    routeGet(defaultData());
    apiMock.delete.mockRejectedValue({
      response: { status: 404, data: { error: "not_found", message: "Entity not found" } },
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: tab }));
    await userEvent.click(await screen.findByRole("button", { name: button }));
    const reads = () => apiMock.get.mock.calls.filter(([u]) => u === url).length;
    const before = reads();
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(reads()).toBeGreaterThan(before));
    expect(toastSpy).toHaveBeenCalledWith({ description: ASSIGNMENT_GONE });
  });

  it("toasts the 409 an already-assigned user produces, which the dialog swallows", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockRejectedValue({
      response: {
        status: 409,
        data: { error: "already_exists", message: "Entity already exists: role_assignment" },
      },
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();

    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "This user already has this role on the selected scope.",
        variant: "destructive",
      })
    );
  });
});

// ─── S-10b — the inherit flag ─────────────────────────────────────────────────

describe("RoleDetailPage — inherit (S-10b)", () => {
  const inheritBox = (scope: HTMLElement) =>
    within(scope).queryByLabelText(/Also applies to the resource.s descendants/);

  afterEach(() => setToastDispatch(null));

  it("offers the flag in the user dialog only once a resource is chosen, and sends inherit: false", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    expect(inheritBox(dialog)).not.toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    await userEvent.click(inheritBox(dialog)!);
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));
    await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
    expect(apiMock.post.mock.calls[0]).toEqual([
      URLS.users,
      { user_id: "u1", resource_id: "res1", inherit: false },
    ]);
  });

  it("I4 twin: a scoped user assignment left checked sends no inherit key", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    expect(inheritBox(dialog)).toBeChecked();
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Assign" }));
    await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
    expect(Object.keys(apiMock.post.mock.calls[0][1]).sort()).toEqual(["resource_id", "user_id"]);
  });

  it("offers it in the group and service-account dialogs, and sends it", async () => {
    routeGet(defaultData(nothingAssigned));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");

    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Group/ }));
    let dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Group"), "g1");
    expect(inheritBox(dialog)).not.toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res2");
    await userEvent.click(inheritBox(dialog)!);
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.groups, {
        group_id: "g1",
        resource_id: "res2",
        inherit: false,
      })
    );

    await userEvent.click(screen.getByRole("button", { name: "service accounts" }));
    await userEvent.click(screen.getByRole("button", { name: /Assign Service Account/ }));
    dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(await within(dialog).findByLabelText("Service account"), "sa1");
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    await userEvent.click(inheritBox(dialog)!);
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.serviceAccounts, {
        service_account_id: "sa1",
        resource_id: "res1",
        inherit: false,
      })
    );
  });

  it("offers no flag on a global role's dialogs, where the server would refuse it", async () => {
    routeGet(defaultData({ [URLS.role]: { ...role, is_global: true } }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    expect(inheritBox(dialog)).not.toBeInTheDocument();
  });

  it("marks a non-inheritable row, and offers the change only on scoped rows", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [
          { user: users[0], resource_id: "res1", inherit: false },
          { user: { ...users[0], id: "u2", username: "bob", display_name: "Bob B", email: "b@x.io" }, resource_id: null, inherit: true },
        ],
      })
    );
    renderPage();
    expect(await screen.findByText("This resource only")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Extend Alice A's Editor assignment to the descendants of Billing" })
    ).toBeInTheDocument();
    // Bob's is tenant-wide: nothing to stop at, so nothing to change.
    expect(screen.queryByRole("button", { name: /Bob B's Editor assignment/ })).not.toBeInTheDocument();
  });

  it("I4 twin: rows written before the field carry no marker and read as inheritable", async () => {
    routeGet(defaultData({ [URLS.users]: [{ user: users[0], resource_id: "res1" }] }));
    renderPage();
    expect(
      await screen.findByRole("button", { name: "Stop Alice A's Editor assignment at Billing" })
    ).toHaveTextContent("Stop here");
    expect(screen.queryByText("This resource only")).not.toBeInTheDocument();
  });

  it("offers no change on a global role's rows", async () => {
    routeGet(
      defaultData({
        [URLS.role]: { ...role, is_global: true },
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: true }],
      })
    );
    renderPage();
    await screen.findByText("Alice A");
    expect(screen.queryByRole("button", { name: /Editor assignment/ })).not.toBeInTheDocument();
  });

  it("changes the flag as unassign-then-assign, after a confirmation that names the effect", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: true }],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Stop Alice A's Editor assignment at Billing" })
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent(/between the two calls the user does not hold it/);
    expect(dialog).toHaveTextContent(/on a deny it re-opens the descendants/);
    expect(dialog).toHaveTextContent(/If the role denies, the deny is lifted between the two calls/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Apply here only" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.delete).toHaveBeenCalledWith(`${URLS.users}/u1`, {
      params: { resource_id: "res1" },
    });
    expect(apiMock.post).toHaveBeenCalledWith(URLS.users, {
      user_id: "u1",
      resource_id: "res1",
      inherit: false,
    });
  });

  it("changes a group's flag back to inheritable with today's body", async () => {
    routeGet(
      defaultData({
        [URLS.groups]: [{ group: groups[0], resource_id: "res2", inherit: false }],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "groups" }));
    await userEvent.click(
      screen.getByRole("button", { name: "Extend Admins's Editor assignment to the descendants of Reports" })
    );
    expect(screen.getByRole("dialog")).toHaveTextContent(
      /If the role denies, the deny is lifted between the two calls/
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Include descendants" })
    );
    await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
    expect(apiMock.delete.mock.calls[0][0]).toBe(`${URLS.groups}/g1`);
    expect(apiMock.post.mock.calls[0][1]).toEqual({ group_id: "g1", resource_id: "res2" });
  });

  it("keeps the dialog open and says the assignment was restored when the re-assign is refused", async () => {
    routeGet(
      defaultData({
        [URLS.serviceAccounts]: [
          { service_account: serviceAccounts[0], resource_id: "res1", inherit: true },
        ],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.post
      .mockRejectedValueOnce({
        response: { status: 403, data: { message: "grant.pre_assign: the four-eyes rule rejected this assignment" } },
      })
      .mockResolvedValueOnce(res(undefined));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: "service accounts" }));
    await userEvent.click(
      screen.getByRole("button", { name: "Stop ingest-worker's Editor assignment at Billing" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Apply here only" }));
    expect(await within(dialog).findByText(/restored as it was/)).toHaveTextContent(
      /four-eyes rule rejected this assignment/
    );
    expect(apiMock.post).toHaveBeenCalledTimes(2);
    expect(apiMock.post.mock.calls[1][1]).toEqual({
      service_account_id: "sa1",
      resource_id: "res1",
    });
  });

  it("says the role is gone when neither the change nor the restore succeeds", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: true }],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.post.mockRejectedValue({
      response: { status: 503, data: { message: "database unavailable" } },
    });
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Stop Alice A's Editor assignment at Billing" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Apply here only" }));
    expect(
      await within(dialog).findByText(/The user no longer holds this role at this resource/)
    ).toHaveTextContent(/Assign the role again\./);
    // The listing is re-read: what the subject holds has changed.
    await waitFor(() =>
      expect(
        apiMock.get.mock.calls.filter(([url]) => url === URLS.users).length
      ).toBeGreaterThan(1)
    );
  });

  it("a refused unassign changes nothing, and says so", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: true }],
      })
    );
    apiMock.delete.mockRejectedValue({
      response: { status: 403, data: { message: "missing permission roles:unassign" } },
    });
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Stop Alice A's Editor assignment at Billing" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Apply here only" }));
    expect(
      await within(dialog).findByText("Nothing was changed: missing permission roles:unassign")
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });
});

// ─── S-10b — making a role global ─────────────────────────────────────────────

describe("RoleDetailPage — making a role global (S-10b)", () => {
  async function toggleGlobalAndSave() {
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByLabelText("Global role"));
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
  }

  it("asks first when the role has non-inheritable assignments, naming them and the effect", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: false }],
        [URLS.groups]: [{ group: groups[0], resource_id: "res2", inherit: false }],
      })
    );
    apiMock.put.mockResolvedValue(res({ ...role, is_global: true }));
    renderPage();
    await toggleGlobalAndSave();

    const question = await screen.findByRole("dialog", { name: "Make this role global?" });
    expect(question).toHaveTextContent(/"Editor" has 2 assignments made to stop at their resource/);
    expect(question).toHaveTextContent(/user "Alice A" at "Billing"/);
    expect(question).toHaveTextContent(/group "Admins" at "Reports"/);
    expect(question).toHaveTextContent(/including the descendants they were made to stop short of/);
    expect(apiMock.put).not.toHaveBeenCalled();

    await userEvent.click(within(question).getByRole("button", { name: "Make global" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(URLS.role, {
        name: "Editor",
        description: "Can edit things",
        is_global: true,
      })
    );
  });

  it("'Keep it scoped' saves nothing and returns to the form as it was", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: false }],
      })
    );
    renderPage();
    await toggleGlobalAndSave();
    const question = await screen.findByRole("dialog", { name: "Make this role global?" });
    await userEvent.click(within(question).getByRole("button", { name: "Keep it scoped" }));
    const form = await screen.findByRole("dialog", { name: "Edit Role" });
    expect(within(form).getByLabelText("Global role")).toBeChecked();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("asks, saying it could not check, when the listings cannot be read", async () => {
    routeGet(defaultData());
    renderPage();
    await screen.findByText("Alice A");
    // The page has its listings; the guard's own read is what fails.
    apiMock.get.mockImplementation((url: string) =>
      url === URLS.users ? Promise.reject(new Error("offline")) : Promise.resolve(res([]))
    );
    await toggleGlobalAndSave();
    expect(
      await screen.findByRole("dialog", { name: "Make this role global?" })
    ).toHaveTextContent(/Could not check the assignments of "Editor", so the number of scoped assignments is unknown\..*Make it global anyway\?/);
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  async function question(overrides: Record<string, unknown>) {
    routeGet(defaultData(overrides));
    renderPage();
    await toggleGlobalAndSave();
    return screen.findByRole("dialog", { name: "Make this role global?" });
  }

  const nothing = { [URLS.users]: [], [URLS.groups]: [], [URLS.serviceAccounts]: [] };

  afterEach(() => useAuthStore.setState({ user: null, isAuthenticated: false }));

  it("counts cascading scoped assignments of one kind, with no split", async () => {
    const dialog = await question({
      ...nothing,
      [URLS.users]: [
        { user: users[0], resource_id: "res1" },
        { user: users[0], resource_id: "res2" },
        { user: users[0], resource_id: null },
      ],
    });
    expect(dialog).toHaveAccessibleDescription(
      'Making "Editor" global widens 2 scoped assignments to the whole tenant. ' +
        "Each then applies to every resource, not only the one it names, because a global role ignores where it is assigned. " +
        "A deny among its grants would then deny there too. Make it global anyway?"
    );
    expect(within(dialog).getByRole("button", { name: "Keep it scoped" })).toHaveFocus();
  });

  it("splits the count when more than one kind is involved", async () => {
    const dialog = await question({
      [URLS.users]: [
        { user: users[0], resource_id: "res1" },
        { user: users[0], resource_id: "res2" },
      ],
      [URLS.groups]: [{ group: groups[0], resource_id: "res1" }],
      [URLS.serviceAccounts]: [{ service_account: serviceAccounts[0], resource_id: "res2" }],
    });
    expect(dialog).toHaveTextContent(
      "widens 4 scoped assignments to the whole tenant: 2 to users, 1 to a group and 1 to a service account."
    );
  });

  it("cancelling leaves the role unchanged", async () => {
    const dialog = await question({ [URLS.users]: [{ user: users[0], resource_id: "res1" }] });
    await userEvent.click(within(dialog).getByRole("button", { name: "Keep it scoped" }));
    expect(await screen.findByRole("dialog", { name: "Edit Role" })).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  function atOrganizationScope() {
    useAuthStore.setState({
      user: {
        id: "admin",
        username: "org-admin",
        email: "o@x.io",
        permissions: ["*"],
        tenant_id: "org-tenant",
        principal_tenant_id: "org-tenant",
        org_id: "o1",
        organization_level: true,
      },
      activeTenantId: null,
      isAuthenticated: true,
      isInitializing: false,
    });
  }

  const limited = { tenant_scope: ["t2"] };

  it("stays truthful for an organization-scope role with both kinds of row", async () => {
    atOrganizationScope();
    const dialog = await question({
      [URLS.users]: [
        // Scoped and tenant-limited: gains nothing, so it is not counted or named.
        { user: users[0], resource_id: "res1", inherit: false, ...limited },
        { user: users[0], resource_id: null },
      ],
      [URLS.groups]: [{ group: groups[0], resource_id: "res2", inherit: false }],
      [URLS.serviceAccounts]: [],
    });
    expect(dialog).toHaveTextContent(
      "widens 1 scoped assignment to every resource of the organization scope. An assignment that names a resource is not carried into the tenants."
    );
    expect(dialog).toHaveTextContent('1 assignment made to stop at its resource (inherit: false): group "Admins" at "Reports".');
    expect(dialog).toHaveTextContent("applies it at every resource of the organization scope, including");
    expect(dialog).toHaveTextContent("It also carries 1 assignment that names no resource into every tenant of the organization.");
    expect(dialog).not.toHaveTextContent(/Alice A|whole tenant/);
  });

  it.each([
    [
      "unlimited rows",
      {
        [URLS.users]: [{ user: users[0], resource_id: null }],
        [URLS.groups]: [{ group: groups[0], resource_id: null }],
      },
      'Making "Editor" global carries 2 assignments that name no resource into every tenant of the organization: 1 to a user and 1 to a group.',
    ],
    [
      "a tenant-limited row",
      { [URLS.users]: [{ user: users[0], resource_id: null, ...limited }] },
      'Making "Editor" global carries 1 assignment that names no resource into the tenants it selects.',
    ],
    [
      "both",
      {
        [URLS.users]: [
          { user: users[0], resource_id: null },
          { user: { ...users[0], id: "u2" }, resource_id: null, ...limited },
        ],
      },
      "carries 2 assignments that name no resource into the tenants. Of those, 1 reaches every tenant of the organization and 1 only the tenants selected for it.",
    ],
  ])("asks at organization scope about %s naming no resource", async (_, rows, text) => {
    atOrganizationScope();
    const dialog = await question({ ...nothing, ...rows });
    expect(dialog).toHaveTextContent(text);
    expect(dialog).not.toHaveTextContent(/scoped assignment/);
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("asks nothing at organization scope when the assignments gain nothing", async () => {
    atOrganizationScope();
    routeGet(
      defaultData({
        ...nothing,
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: false, ...limited }],
      })
    );
    apiMock.put.mockResolvedValue(res({ ...role, is_global: true }));
    renderPage();
    await toggleGlobalAndSave();
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("dialog", { name: "Make this role global?" })).not.toBeInTheDocument();
  });

  it("with no scoped assignment, saves at once with no question", async () => {
    routeGet(defaultData());
    apiMock.put.mockResolvedValue(res({ ...role, is_global: true }));
    renderPage();
    await toggleGlobalAndSave();
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("dialog", { name: "Make this role global?" })).not.toBeInTheDocument();
  });

  it("I4 twin: an edit that leaves the role scoped reads nothing more and asks nothing", async () => {
    routeGet(
      defaultData({
        [URLS.users]: [{ user: users[0], resource_id: "res1", inherit: false }],
      })
    );
    const listingReads = () =>
      apiMock.get.mock.calls.filter(([url]) =>
        [URLS.users, URLS.groups, URLS.serviceAccounts].includes(url as string)
      ).length;
    // Count the listing reads at the instant the PUT is issued: the guard
    // would have read all three before it.
    let readsAtPut = -1;
    apiMock.put.mockImplementation(() => {
      readsAtPut = listingReads();
      return Promise.resolve(res(role));
    });
    renderPage();
    await screen.findByText("Alice A");
    await userEvent.click(screen.getByRole("button", { name: "Edit" }));
    const readsBefore = listingReads();
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Save Changes" })
    );
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(readsAtPut).toBe(readsBefore);
    expect(screen.queryByRole("dialog", { name: "Make this role global?" })).not.toBeInTheDocument();
  });
});

// ─── RS-1 — one role on several scopes ────────────────────────────────────────

describe("RoleDetailPage — one subject on several scopes (RS-1)", () => {
  const twice = <K extends string, T>(key: K, subject: T) => [
    { ...({ [key]: subject } as Record<K, T>), resource_id: "res1" },
    { ...({ [key]: subject } as Record<K, T>), resource_id: "res2" },
  ];
  const duplicate = {
    response: {
      status: 409,
      data: { error: "already_exists", message: "Entity already exists: role_assignment" },
    },
  };
  const TABS = {
    users: {
      list: URLS.users,
      rows: twice("user", users[0]),
      unassign: "Unassign alice",
      path: `${URLS.users}/u1`,
    },
    groups: {
      list: URLS.groups,
      rows: twice("group", groups[0]),
      unassign: "Unassign group Admins",
      path: `${URLS.groups}/g1`,
    },
    "service accounts": {
      list: URLS.serviceAccounts,
      rows: twice("service_account", serviceAccounts[0]),
      unassign: "Unassign service account ingest-worker",
      path: `${URLS.serviceAccounts}/sa1`,
    },
  };

  afterEach(() => setToastDispatch(null));

  it.each(Object.entries(TABS))(
    "lists a subject twice on the %s tab and removes the row that was chosen",
    async (tab, { list, rows, unassign, path }) => {
      routeGet(defaultData({ [list]: rows }));
      apiMock.delete.mockResolvedValue(res(undefined));
      renderPage();
      await screen.findByText("Editor");
      await userEvent.click(screen.getByRole("button", { name: tab }));
      expect(
        await screen.findByRole("button", { name: `${unassign} under Billing` })
      ).toBeInTheDocument();
      await userEvent.click(
        screen.getByRole("button", { name: `${unassign} under Reports` })
      );
      const dialog = screen.getByRole("dialog");
      expect(dialog).toHaveTextContent(/under "Reports"/);
      expect(dialog).toHaveTextContent(
        /Only this assignment is removed; the other assignments of this role are left alone/
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
      await waitFor(() =>
        expect(apiMock.delete).toHaveBeenCalledWith(path, {
          params: { resource_id: "res2" },
        })
      );
      expect(apiMock.delete).toHaveBeenCalledTimes(1);
    }
  );

  it("says which row goes when the unscoped one is removed, and what a global role keeps", async () => {
    routeGet(
      defaultData({
        [URLS.role]: { ...role, is_global: true },
        [URLS.users]: [
          { user: users[0], resource_id: null },
          { user: users[0], resource_id: "res1", inherit: false },
        ],
      })
    );
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign alice (not resource-scoped)" })
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent(/Only the tenant-wide assignment is removed/);
    expect(dialog).toHaveTextContent(/keeps applying to every resource/);
    // A global role stops nowhere, whatever the row was written with.
    expect(screen.queryByText("This resource only")).not.toBeInTheDocument();
    expect(screen.getByText("Billing")).toHaveAttribute(
      "title",
      expect.stringContaining("the role is global")
    );
  });

  it("offers a user who holds the role on every scope but the one selected", async () => {
    routeGet(defaultData());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign User/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "al");
    expect(await within(dialog).findByText("Already assigned")).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: "Assign" })).not.toBeInTheDocument();

    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    expect(within(dialog).getByRole("note")).toHaveTextContent(/already holds this role tenant-wide/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.users, {
        user_id: "u1",
        resource_id: "res1",
      })
    );
  });

  it.each([
    ["groups", /Assign Group/, "Group", "g1", "group"],
    ["service accounts", /Assign Service Account/, "Service account", "sa1", "service account"],
  ] as const)(
    "disables a held subject in the %s dialog, and words the 409",
    async (tab, open, label, id, kind) => {
      routeGet(defaultData());
      apiMock.post.mockRejectedValue(duplicate);
      renderPage();
      await screen.findByText("Editor");
      await userEvent.click(screen.getByRole("button", { name: tab }));
      await userEvent.click(screen.getByRole("button", { name: open }));
      const dialog = screen.getByRole("dialog");
      const held = await within(dialog).findByRole("option", { name: /already assigned/ });
      expect(held).toBeDisabled();

      await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
      expect(held).toBeEnabled();
      await userEvent.selectOptions(within(dialog).getByLabelText(label), id);
      expect(within(dialog).getByRole("note")).toHaveTextContent(/tenant-wide/);
      await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(
        `This ${kind} already has this role on the selected scope.`
      );
      expect(apiMock.post).toHaveBeenCalledTimes(1);

      // Picked while free, then the scope moved to the held one.
      await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "");
      await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
      expect(apiMock.post).toHaveBeenCalledTimes(1);
    }
  );
});

describe("RoleDetailPage — scope caption of a global role", () => {
  it.each([
    ["users", /Assign User/, "user"],
    ["groups", /Assign Group/, "group"],
    ["service accounts", /Assign Service Account/, "service account"],
  ] as const)("is truthful in the %s dialog", async (tab, open, kind) => {
    routeGet(defaultData({ [URLS.role]: { ...role, is_global: true } }));
    renderPage();
    await screen.findByText("Editor");
    await userEvent.click(screen.getByRole("button", { name: tab }));
    await userEvent.click(screen.getByRole("button", { name: open }));
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByRole("option", { name: /Billing/ });
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    expect(dialog).toHaveTextContent(
      `This role is global: the ${kind} gets it on every resource of the tenant, not only the selected one.`
    );
    expect(dialog).not.toHaveTextContent(/only under the selected resource/);
  });
});
