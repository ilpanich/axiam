import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { GroupDetailPage } from "./GroupDetailPage";
import { makeClient } from "@/test/renderWithProviders";
import { setToastDispatch } from "@/hooks/useToast";
import { ASSIGNMENT_GONE } from "@/lib/assignmentText";

const group = {
  id: "g1",
  name: "Engineering",
  description: "Builders",
  created_at: "2026-01-01T00:00:00Z",
};

const members = [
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
    metadata: { display_name: "Alice A" },
    is_locked: false,
    locked_until: null,
    failed_login_attempts: 0,
  },
];

const deployRole = { id: "r1", name: "Deploy", description: "Deploy access", is_global: false, created_at: "t" };

/**
 * `GET /groups/{id}/roles` returns assignment rows — the role plus the resource
 * the grant is scoped to. `resource_id: null` is a global assignment.
 */
const groupRoles = [{ role: deployRole, resource_id: null }];

const serviceAccounts = [
  { id: "sa1", name: "ingest-worker", client_id: "sa_abc", status: "Active" },
];

const URLS = {
  group: "/api/v1/groups/g1",
  members: "/api/v1/groups/g1/members",
  roles: "/api/v1/groups/g1/roles",
  serviceAccounts: "/api/v1/groups/g1/service-accounts",
  allServiceAccounts: "/api/v1/service-accounts",
};

function routeGet(map: Record<string, unknown>) {
  apiMock.get.mockImplementation((url: string) => {
    if (url in map) return Promise.resolve(res(map[url]));
    if (url.startsWith("/api/v1/users?"))
      return Promise.resolve(res({ items: [{ ...members[0], id: "u2", username: "carol", email: "carol@x.io", display_name: "Carol" }], total: 1, offset: 0, limit: 20 }));
    return Promise.resolve(res([]));
  });
}

function defaults(overrides: Record<string, unknown> = {}) {
  return {
    "/api/v1/roles": [deployRole, { id: "r2", name: "Audit", is_global: true, created_at: "t" }],
    [URLS.group]: group,
    [URLS.members]: members,
    [URLS.roles]: groupRoles,
    [URLS.serviceAccounts]: serviceAccounts,
    [URLS.allServiceAccounts]: serviceAccounts,
    ...overrides,
  };
}

function renderPage() {
  const client = makeClient();
  const router = createMemoryRouter(
    [{ path: "/groups/:groupId", element: <GroupDetailPage /> }],
    { initialEntries: ["/groups/g1"] }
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

describe("GroupDetailPage", () => {
  it("shows an error state when the group fails to load", async () => {
    apiMock.get.mockImplementation((url: string) => {
      if (url === URLS.group) return Promise.reject(new Error("nope"));
      return Promise.resolve(res([]));
    });
    renderPage();
    expect(
      await screen.findByText("Group not found or failed to load.")
    ).toBeInTheDocument();
  });

  it("renders group info, members and assigned roles", async () => {
    routeGet(defaults());
    renderPage();
    expect(await screen.findByText("Engineering")).toBeInTheDocument();
    expect(screen.getByText("Builders")).toBeInTheDocument();
    expect(await screen.findByText("Alice A")).toBeInTheDocument();
    expect(screen.getByText("alice@x.io")).toBeInTheDocument();
    expect(await screen.findByText("Deploy")).toBeInTheDocument();
  });

  it("edits the group and submits the update", async () => {
    routeGet(defaults());
    apiMock.put.mockResolvedValue(res({ ...group, name: "Engineering 2" }));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Name *")).toHaveValue("Engineering");
    const name = within(dialog).getByLabelText("Name *");
    await userEvent.clear(name);
    await userEvent.type(name, "Engineering 2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/groups/g1", {
        name: "Engineering 2",
        description: "Builders",
      })
    );
  });

  it("validates a blank name when editing", async () => {
    routeGet(defaults());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.clear(within(dialog).getByLabelText("Name *"));
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Name is required.")).toBeInTheDocument();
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

  it("removes a member after confirmation", async () => {
    routeGet(defaults());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove alice from group" })
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove Member/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/groups/g1/members/u1")
    );
  });

  it("adds a member via the user search dialog", async () => {
    routeGet(defaults());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Add Member/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Search users"), "ca");
    await userEvent.click(await within(dialog).findByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/groups/g1/members", { user_id: "u2" })
    );
  });

  it("unassigns a role after confirmation", async () => {
    routeGet(defaults());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign role Deploy" })
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Unassign Role/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {})
    );
  });

  // S2-R6: somebody else removed it first. The server says 404; the page
  // closes the question and reads the list again.
  it("re-reads the list when the assignment is already gone", async () => {
    let present = true;
    const data = defaults();
    apiMock.get.mockImplementation((url: string) =>
      Promise.resolve(res(url === URLS.roles && !present ? [] : (data[url] ?? [])))
    );
    apiMock.delete.mockImplementation(() => {
      present = false;
      return Promise.reject({
        response: { status: 404, data: { error: "not_found", message: "Entity not found" } },
      });
    });
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign role Deploy" })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Unassign" })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(screen.queryByText("Deploy")).not.toBeInTheDocument());
    expect(toastSpy).toHaveBeenCalledWith({ description: ASSIGNMENT_GONE });
  });

  // The panel this page's role list calls — `GET /groups/{id}/roles` — was
  // never registered server-side until now, so it 404'd and rendered empty
  // regardless of what the group actually held.

  it("shows the resource a scoped role assignment applies under", async () => {
    routeGet(
      defaults({
        [URLS.roles]: [{ role: deployRole, resource_id: "res1" }],
        "/api/v1/resources": [{ id: "res1", name: "Billing", created_at: "t" }],
      })
    );
    renderPage();
    const row = (await screen.findByText("Deploy")).closest("li")!;
    expect(within(row).getByText("Billing")).toBeInTheDocument();
    expect(within(row).queryByText("Global")).not.toBeInTheDocument();
  });

  it("sends the resource_id back when unassigning a scoped role", async () => {
    routeGet(
      defaults({
        [URLS.roles]: [{ role: deployRole, resource_id: "res1" }],
        "/api/v1/resources": [{ id: "res1", name: "Billing", created_at: "t" }],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign role Deploy" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {
        params: { resource_id: "res1" },
      })
    );
  });

  it("badges an unscoped role assignment as global", async () => {
    routeGet(defaults());
    renderPage();
    const row = (await screen.findByText("Deploy")).closest("li")!;
    expect(within(row).getByText("Tenant-wide")).toBeInTheDocument();
  });

  it("shows empty member/role states when nothing is present", async () => {
    routeGet(
      defaults({ [URLS.members]: [], [URLS.roles]: [], [URLS.serviceAccounts]: [] })
    );
    renderPage();
    expect(await screen.findByText("No members in this group yet.")).toBeInTheDocument();
    expect(
      await screen.findByText(/No service accounts in this group/)
    ).toBeInTheDocument();
    expect(
      await screen.findByText(/No roles assigned to this group\./)
    ).toBeInTheDocument();
  });

  it("assigns a role to the group from the group's own page", async () => {
    // Until this dialog existed the page could list and revoke assignments but
    // not make one, so the only route to a group's roles ran through whichever
    // role you happened to open.
    routeGet(defaults());
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign Role/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r2/groups", {
        group_id: "g1",
      })
    );
  });

  it("refuses to assign without a role, and says which field is missing", async () => {
    routeGet(defaults());
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign Role/ }));
    const dialog = screen.getByRole("dialog");
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Please select a role.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("lists the group's service-account members separately from its people", async () => {
    // Separately, not merged: the two return different shapes, and a page that
    // says "members" has to say which rows are humans.
    routeGet(defaults());
    renderPage();
    expect(await screen.findByText("ingest-worker")).toBeInTheDocument();
    expect(screen.getByText("sa_abc")).toBeInTheDocument();
  });

  it("adds a service account to the group", async () => {
    // Which is the point of putting machines in a group at all: the fleet
    // inherits every role assigned to the group, granted and revoked as one
    // thing rather than one edge per device.
    routeGet(defaults({ [URLS.serviceAccounts]: [] }));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: /Add Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Service account"),
      "sa1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Add" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.serviceAccounts, {
        service_account_id: "sa1",
      })
    );
  });

  it("refuses to add without a service account selected", async () => {
    routeGet(defaults({ [URLS.serviceAccounts]: [] }));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: /Add Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add" }));

    expect(
      await screen.findByText("Please select a service account.")
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("surfaces the server's refusal when it is already a member", async () => {
    // A 409 rather than a failure, and worth saying which.
    routeGet(defaults({ [URLS.serviceAccounts]: [] }));
    apiMock.post.mockRejectedValue(new Error("already a member"));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", { name: /Add Service Account/ })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Service account"),
      "sa1"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Add" }));

    expect(await screen.findByText("already a member")).toBeInTheDocument();
  });

  it("removes a service account from the group", async () => {
    routeGet(defaults());
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();

    await userEvent.click(
      await screen.findByRole("button", {
        name: "Remove service account ingest-worker from group",
      })
    );
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(within(confirm).getByRole("button", { name: "Delete" }));

    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith(
        "/api/v1/groups/g1/service-accounts/sa1"
      )
    );
  });
});

// ─── S-10b — the inherit flag ─────────────────────────────────────────────────

describe("GroupDetailPage — inherit (S-10b)", () => {
  const RESOURCES = { "/api/v1/resources": [{ id: "res1", name: "Billing", created_at: "t" }] };
  const auditRole = { id: "r2", name: "Audit", is_global: true, created_at: "t" };

  it("marks a non-inheritable assignment and offers the change on it", async () => {
    routeGet(
      defaults({
        ...RESOURCES,
        [URLS.roles]: [{ role: deployRole, resource_id: "res1", inherit: false }],
      })
    );
    renderPage();
    const row = (await screen.findByText("Deploy")).closest("li")!;
    expect(within(row).getByText("This resource only")).toBeInTheDocument();
    expect(
      within(row).getByRole("button", {
        name: "Extend Engineering's Deploy assignment to the descendants of Billing",
      })
    ).toHaveTextContent("Include descendants");
  });

  it("I4 twin: an inheritable scoped row carries no marker; a global role's row offers no change", async () => {
    routeGet(
      defaults({
        ...RESOURCES,
        [URLS.roles]: [
          { role: deployRole, resource_id: "res1" },
          { role: auditRole, resource_id: "res1", inherit: true },
        ],
      })
    );
    renderPage();
    const deploy = (await screen.findByText("Deploy")).closest("li")!;
    expect(within(deploy).queryByText("This resource only")).not.toBeInTheDocument();
    expect(
      within(deploy).getByRole("button", { name: "Stop Engineering's Deploy assignment at Billing" })
    ).toBeInTheDocument();
    const audit = screen.getByText("Audit").closest("li")!;
    expect(within(audit).queryByRole("button", { name: /assignment/ })).not.toBeInTheDocument();
  });

  it("changes the flag as unassign-then-assign on the group's own routes", async () => {
    routeGet(
      defaults({
        ...RESOURCES,
        [URLS.roles]: [{ role: deployRole, resource_id: "res1", inherit: true }],
      })
    );
    apiMock.delete.mockResolvedValue(res(undefined));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Stop Engineering's Deploy assignment at Billing" })
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent(/between the two calls the group does not hold it/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Apply here only" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {
      params: { resource_id: "res1" },
    });
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/groups", {
      group_id: "g1",
      resource_id: "res1",
      inherit: false,
    });
  });

  it("the page's Assign Role dialog sends inherit: false for a scoped, non-global role", async () => {
    routeGet(defaults(RESOURCES));
    apiMock.post.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: /Assign Role/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "r1");
    await waitFor(() =>
      expect(within(dialog).getByRole("option", { name: "Billing" })).toBeInTheDocument()
    );
    await userEvent.selectOptions(within(dialog).getByLabelText("Scope"), "res1");
    await userEvent.click(within(dialog).getByLabelText(/Also applies to the resource.s descendants/));
    await userEvent.click(within(dialog).getByRole("button", { name: "Assign" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/roles/r1/groups", {
        group_id: "g1",
        resource_id: "res1",
        inherit: false,
      })
    );
  });
});

describe("GroupDetailPage — one role on several scopes (RS-1)", () => {
  const twoRows = {
    "/api/v1/resources": [
      { id: "res1", name: "Billing", created_at: "t" },
      { id: "res2", name: "Reports", created_at: "t" },
    ],
    [URLS.roles]: [
      { role: deployRole, resource_id: "res1" },
      { role: deployRole, resource_id: "res2" },
    ],
  };

  it("removes the chosen row and leaves the other", async () => {
    routeGet(defaults(twoRows));
    apiMock.delete.mockResolvedValue(res(undefined));
    renderPage();
    await userEvent.click(
      await screen.findByRole("button", { name: "Unassign role Deploy under Reports" })
    );
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent(/other assignments of this role are left alone/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Unassign" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/roles/r1/groups/g1", {
        params: { resource_id: "res2" },
      })
    );
    expect(apiMock.delete).toHaveBeenCalledTimes(1);
  });

  it("disables the scopes already held in the assign dialog", async () => {
    routeGet(defaults(twoRows));
    renderPage();
    await screen.findAllByText("Deploy");
    await userEvent.click(screen.getByRole("button", { name: "Assign Role" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.selectOptions(await within(dialog).findByLabelText("Role"), "r1");
    for (const name of ["Billing (already assigned)", "Reports (already assigned)"]) {
      expect(await within(dialog).findByRole("option", { name })).toBeDisabled();
    }
  });
});
