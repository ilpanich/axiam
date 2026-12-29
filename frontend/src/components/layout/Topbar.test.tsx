import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { Topbar } from "@/components/layout/Topbar";
import { useAuthStore, type AuthUser } from "@/stores/auth";
import { makeClient } from "@/test/renderWithProviders";
import { res } from "@/test/apiMock";

const { apiMock } = vi.hoisted(() => ({
  apiMock: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}));

vi.mock("@/lib/api", () => ({ default: apiMock }));

const user: AuthUser = {
  id: "u1",
  username: "admin",
  email: "admin@x.io",
  permissions: ["*"],
  tenant_id: "t1",
};

function renderTopbar(
  onMenuClick: () => void = vi.fn(),
  opts: { initialPath?: string; routes?: unknown[] } = {}
) {
  const client = makeClient();
  const routes = opts.routes ?? [
    {
      path: "/organizations",
      handle: { crumb: "Organizations" },
      children: [
        {
          path: ":orgId",
          element: <Topbar onMenuClick={onMenuClick} />,
          handle: { crumb: "Organization Details" },
        },
      ],
    },
  ];
  const router = createMemoryRouter(routes as never, {
    initialEntries: [opts.initialPath ?? "/organizations/123"],
  });
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user,
    isAuthenticated: true,
    isInitializing: false,
    tenantSlug: null,
    orgSlug: null,
  });
});

describe("Topbar", () => {
  it("renders the breadcrumb trail built from route handles", () => {
    renderTopbar();
    expect(screen.getByText("AXIAM")).toBeInTheDocument();
    expect(screen.getByText("Organizations")).toBeInTheDocument();
    expect(screen.getByText("Organization Details")).toBeInTheDocument();
  });

  // A client consent asks a different question than a scope release, in the
  // language the request named; the breadcrumb must say the same thing.
  it.each([
    ["en", "address", "Share your details"],
    ["en", "openid", "Allow an application"],
    ["it", "address", "Condividi i tuoi dati"],
    ["it", "openid", "Autorizza un'applicazione"],
    ["fr", "openid", "Autoriser une application"],
    ["de", "openid", "Anwendung zulassen"],
    ["es", "openid", "Autorizar una aplicación"],
  ])("names the consent question in %s for scope %s", async (locale, scope, crumb) => {
    const { router: appRouter } = await import("@/router");
    type Route = { path?: string; handle?: unknown; children?: Route[] };
    const find = (routes: Route[]): Route | undefined =>
      routes.map((r) => (r.path === "consent" ? r : find(r.children ?? []))).find(Boolean);
    const returnTo = `/oauth2/authorize?client_id=app&scope=${scope}`;
    renderTopbar(vi.fn(), {
      routes: [
        {
          path: "/consent",
          element: <Topbar onMenuClick={vi.fn()} />,
          handle: find(appRouter.routes as Route[])?.handle,
        },
      ],
      initialPath: `/consent?ui_locale=${locale}&return_to=${encodeURIComponent(returnTo)}`,
    });
    expect(screen.getByRole("navigation", { name: "Breadcrumb" })).toHaveTextContent(crumb);
  });

  it("calls onMenuClick when the hamburger button is clicked", async () => {
    const onMenuClick = vi.fn();
    renderTopbar(onMenuClick);
    await userEvent.click(screen.getByLabelText("Open navigation menu"));
    expect(onMenuClick).toHaveBeenCalledTimes(1);
  });

  it("offers an organization-level user with no context the organization scope", () => {
    useAuthStore.setState({ user: { ...user, organization_level: true } });
    renderTopbar();
    expect(
      screen.getByRole("button", { name: /org \/ Organization/ })
    ).toBeInTheDocument();
  });

  it("shows the user's initial and username, falling back to 'U'/'User' when absent", () => {
    renderTopbar();
    expect(screen.getByText("A")).toBeInTheDocument();
    expect(screen.getByText("admin")).toBeInTheDocument();

    useAuthStore.setState({ user: null });
  });

  it("falls back to default avatar/label when there is no user", () => {
    useAuthStore.setState({ user: null });
    renderTopbar();
    expect(screen.getByText("U")).toBeInTheDocument();
    expect(screen.getByText("User")).toBeInTheDocument();
  });

  it("opens the tenant menu and closes the user menu when tenant button clicked", async () => {
    useAuthStore.setState({ user: { ...user, organization_level: true } });
    renderTopbar();
    await userEvent.click(screen.getByLabelText("User menu"));
    expect(screen.getByRole("menu", { name: "User menu" })).toBeInTheDocument();

    await userEvent.click(screen.getByText(/org \/ Organization/).closest("button")!);
    expect(screen.getByRole("menu", { name: "Tenant selector" })).toBeInTheDocument();
    expect(screen.queryByRole("menu", { name: "User menu" })).not.toBeInTheDocument();
  });

  // ─── Tenant switching ───────────────────────────────────────────────────────

  const member: AuthUser = {
    ...user,
    permissions: ["tenants:list"],
    org_id: "o1",
    tenant_name: "Default",
  };

  async function openSwitcher() {
    await userEvent.click(
      await screen.findByRole("button", { name: /axiam-corp \/ default/ })
    );
  }

  const orgs = [{ id: "o1", name: "AXIAM Corp", slug: "axiam-corp" }];
  const tenantRows = [
    { id: "t1", name: "Default", slug: "default", organization_id: "o1" },
    { id: "t2", name: "Research & Development", slug: "rd", organization_id: "o1" },
  ];

  /** Route the two GETs the switcher makes; anything else is empty. */
  function mockTenantLookup() {
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/organizations") return res({ items: orgs, total: 1 });
      if (url === "/api/v1/organizations/o1/tenants")
        return res({ items: tenantRows, total: tenantRows.length });
      return res({ items: [], total: 0 });
    });
  }

  it("lists the organization's tenants and marks the current one", async () => {
    useAuthStore.setState({ user: member, tenantSlug: "default", orgSlug: "axiam-corp" });
    mockTenantLookup();
    renderTopbar();

    await openSwitcher();

    const current = await screen.findByRole("menuitem", { name: /Default/ });
    expect(current).toHaveAttribute("aria-current", "true");
    expect(
      screen.getByRole("menuitem", { name: /Research & Development/ })
    ).not.toHaveAttribute("aria-current");
  });

  it("signs out and hands the login page the target tenant", async () => {
    // A session is bound to one tenant and a user record belongs to one tenant,
    // so switching cannot re-scope the current session — it has to end it and
    // re-authenticate against the target. The pre-filled slugs are what keep
    // that from being a dead end.
    useAuthStore.setState({ user: member, tenantSlug: "default", orgSlug: "axiam-corp" });
    mockTenantLookup();
    apiMock.post.mockResolvedValue(res({}));
    renderTopbar();

    await openSwitcher();
    await userEvent.click(
      await screen.findByRole("menuitem", { name: /Research & Development/ })
    );

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/logout")
    );
    await waitFor(() =>
      expect(useAuthStore.getState().isAuthenticated).toBe(false)
    );
  });

  it("picking the tenant you are already in just closes the menu", async () => {
    useAuthStore.setState({ user: member, tenantSlug: "default", orgSlug: "axiam-corp" });
    mockTenantLookup();
    apiMock.post.mockResolvedValue(res({}));
    renderTopbar();

    await openSwitcher();
    await userEvent.click(await screen.findByRole("menuitem", { name: /Default/ }));

    await waitFor(() =>
      expect(
        screen.queryByRole("menu", { name: "Tenant selector" })
      ).not.toBeInTheDocument()
    );
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  // ─── One tenant (tenant-level) ──────────────────────────────────────────────

  /** The label is text: no button, no menu, nothing to focus. */
  function expectTenantLabel(text: string) {
    const label = screen.getByText(text).closest("p")!;
    expect(label).toHaveTextContent(`Current tenant: ${text}`);
    expect(label.closest("button, [tabindex], [aria-haspopup]")).toBeNull();
    expect(label.querySelector("button, a, [tabindex]")).toBeNull();
    expect(screen.getAllByRole("button")).toHaveLength(2); // navigation, user menu
  }

  const tenantCalls = () =>
    apiMock.get.mock.calls.filter(([url]) => String(url).includes("/organizations"));

  it("shows the only tenant's name as a read-only label", async () => {
    useAuthStore.setState({ user: member, tenantSlug: "default", orgSlug: "axiam-corp" });
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/organizations/o1/tenants"
        ? res({ items: [tenantRows[0]], total: 1 })
        : res({ items: [], total: 0 })
    );
    renderTopbar();

    await waitFor(() => expect(tenantCalls()).toHaveLength(1));
    expectTenantLabel("axiam-corp / Default");
    // Never the organization listing, which this caller is refused.
    expect(tenantCalls()[0]![0]).toBe("/api/v1/organizations/o1/tenants");
  });

  it("shows the label while the list is loading and when it fails", async () => {
    useAuthStore.setState({ user: member, tenantSlug: "default", orgSlug: "axiam-corp" });
    let fail!: (reason: Error) => void;
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/organizations/o1/tenants"
        ? new Promise((_, reject) => (fail = reject))
        : res({ items: [], total: 0 })
    );
    renderTopbar();

    await waitFor(() => expect(tenantCalls()).toHaveLength(1));
    expectTenantLabel("axiam-corp / Default");

    fail(new Error("500"));
    await waitFor(() => expectTenantLabel("axiam-corp / Default"));
  });

  it("shows the label, and asks for nothing, without tenants:list", async () => {
    useAuthStore.setState({
      user: { ...member, permissions: [] },
      tenantSlug: "default",
      orgSlug: "axiam-corp",
    });
    renderTopbar();

    expectTenantLabel("axiam-corp / Default");
    expect(tenantCalls()).toHaveLength(0);
  });

  it("falls back to the slug, never the id, when the server sends no name", () => {
    useAuthStore.setState({ tenantSlug: "acme", orgSlug: "org1" });
    renderTopbar();

    expectTenantLabel("org1 / acme");
    expect(screen.queryByText(/t1/)).not.toBeInTheDocument();
  });

  it("shows nothing for a tenant it can neither name nor slug", () => {
    renderTopbar();
    expect(screen.queryByText(/Current tenant/)).not.toBeInTheDocument();
    expect(screen.getAllByRole("button")).toHaveLength(2);
  });

  it("opens the user menu showing username/email and a sign-out option", async () => {
    renderTopbar();
    await userEvent.click(screen.getByLabelText("User menu"));
    const menu = screen.getByRole("menu", { name: "User menu" });
    expect(menu).toBeInTheDocument();
    expect(screen.getByText("admin@x.io")).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /Sign out/ })).toBeInTheDocument();
  });

  it("closes open menus when Escape is pressed", async () => {
    renderTopbar();
    await userEvent.click(screen.getByLabelText("User menu"));
    expect(screen.getByRole("menu", { name: "User menu" })).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("menu", { name: "User menu" })).not.toBeInTheDocument();
  });

  it("closes open menus when the backdrop is clicked", async () => {
    renderTopbar();
    await userEvent.click(screen.getByLabelText("User menu"));
    expect(screen.getByRole("menu", { name: "User menu" })).toBeInTheDocument();
    const backdrop = document.querySelector(".fixed.inset-0.z-40");
    expect(backdrop).toBeTruthy();
    fireEvent.click(backdrop!);
    expect(screen.queryByRole("menu", { name: "User menu" })).not.toBeInTheDocument();
  });

  it("navigates the menu items with ArrowDown/ArrowUp/Home/End", async () => {
    renderTopbar();
    await userEvent.click(screen.getByLabelText("User menu"));
    const menu = screen.getByRole("menu", { name: "User menu" });
    const signOut = screen.getByRole("menuitem", { name: /Sign out/ });
    await waitFor(() => expect(document.activeElement).toBe(signOut));

    fireEvent.keyDown(menu, { key: "ArrowDown" });
    expect(document.activeElement).toBe(signOut);
    fireEvent.keyDown(menu, { key: "ArrowUp" });
    expect(document.activeElement).toBe(signOut);
    fireEvent.keyDown(menu, { key: "Home" });
    expect(document.activeElement).toBe(signOut);
    fireEvent.keyDown(menu, { key: "End" });
    expect(document.activeElement).toBe(signOut);
  });

  it("logs out successfully: posts to logout, clears query cache and auth, navigates to /login", async () => {
    apiMock.post.mockResolvedValue(res({}));
    // A link offer does not outlive the sign-out.
    sessionStorage.setItem("axiam.sso.link-offer", "{}");
    renderTopbar(vi.fn(), {
      routes: [
        {
          path: "/organizations",
          handle: { crumb: "Organizations" },
          children: [
            {
              path: ":orgId",
              element: <Topbar onMenuClick={vi.fn()} />,
              handle: { crumb: "Organization Details" },
            },
          ],
        },
        { path: "/login", element: <div>Login screen</div> },
      ],
    });
    await userEvent.click(screen.getByLabelText("User menu"));
    await userEvent.click(screen.getByRole("menuitem", { name: /Sign out/ }));

    await waitFor(() => expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/logout"));
    await waitFor(() => expect(screen.getByText("Login screen")).toBeInTheDocument());
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    expect(sessionStorage.getItem("axiam.sso.link-offer")).toBeNull();
  });

  // ─── Pending sign-in requests (CIBA, D-74, #566) ────────────────────────────

  const pendingRequest = (id: string, name: string) => ({
    request_id: id,
    version: 0,
    client_id: "cc_1",
    client_name: name,
    scopes: ["openid"],
    binding_message: "W4SCT",
    requested_acr: [],
    step_up_required: null,
    expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  });

  it("badges the user menu with the number of waiting sign-in requests", async () => {
    apiMock.get.mockResolvedValue(
      res({
        requests: [
          pendingRequest("0b7f3a52-6c1e-4f0a-9d63-1f2a3b4c5d6e", "Call Centre"),
          pendingRequest("1c8f4b63-7d2f-4a1b-8e74-2a3b4c5d6e7f", "Kiosk"),
        ],
      }),
    );
    renderTopbar();

    expect(await screen.findByTestId("pending-sign-ins-badge")).toHaveTextContent("2");
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/ciba/requests", {
      params: { status: "pending" },
    });
    expect(
      screen.getByRole("button", { name: "User menu, 2 sign-in requests waiting" }),
    ).toBeInTheDocument();
  });

  it("counts the requests the server left out of a truncated list (#599)", async () => {
    const ids = [1, 2, 3, 4, 5, 6].map((n) => `0b7f3a52-6c1e-4f0a-9d63-1f2a3b4c5d6${n}`);
    apiMock.get.mockResolvedValue(
      res({
        requests: ids.map((id, i) => pendingRequest(id, `Client ${i}`)),
        total_pending: 53,
        truncated: true,
      }),
    );
    renderTopbar();

    expect(await screen.findByTestId("pending-sign-ins-badge")).toHaveTextContent("53");
    expect(
      screen.getByRole("button", { name: "User menu, 53 sign-in requests waiting" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /User menu/ }));
    expect(await screen.findByText("and 48 more")).toBeInTheDocument();
  });

  it("shows no badge when nothing is waiting, or when the list is refused", async () => {
    apiMock.get.mockResolvedValue(res({ requests: [] }));
    const { unmount } = renderTopbar();
    await waitFor(() => expect(apiMock.get).toHaveBeenCalled());
    expect(screen.queryByTestId("pending-sign-ins-badge")).not.toBeInTheDocument();
    unmount();

    apiMock.get.mockRejectedValue(new Error("403"));
    renderTopbar();
    await waitFor(() => expect(apiMock.get).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId("pending-sign-ins-badge")).not.toBeInTheDocument();
    expect(screen.getByLabelText("User menu")).toBeInTheDocument();
  });

  it("lists the waiting requests in the menu and opens the approval page", async () => {
    const id = "0b7f3a52-6c1e-4f0a-9d63-1f2a3b4c5d6e";
    apiMock.get.mockResolvedValue(res({ requests: [pendingRequest(id, "Call Centre")] }));
    renderTopbar(vi.fn(), {
      routes: [
        {
          path: "/organizations/:orgId",
          element: <Topbar onMenuClick={vi.fn()} />,
        },
        { path: "/ciba/approve", element: <div>Approval page</div> },
      ],
    });
    await screen.findByTestId("pending-sign-ins-badge");
    await userEvent.click(screen.getByRole("button", { name: /^User menu/ }));
    await userEvent.click(screen.getByRole("menuitem", { name: /Call Centre/ }));

    expect(await screen.findByText("Approval page")).toBeInTheDocument();
  });

  it("still clears auth and navigates to /login even when the logout request fails", async () => {
    apiMock.post.mockRejectedValue(new Error("network down"));
    renderTopbar(vi.fn(), {
      routes: [
        {
          path: "/organizations",
          handle: { crumb: "Organizations" },
          children: [
            {
              path: ":orgId",
              element: <Topbar onMenuClick={vi.fn()} />,
              handle: { crumb: "Organization Details" },
            },
          ],
        },
        { path: "/login", element: <div>Login screen</div> },
      ],
    });
    await userEvent.click(screen.getByLabelText("User menu"));
    await userEvent.click(screen.getByRole("menuitem", { name: /Sign out/ }));

    await waitFor(() => expect(screen.getByText("Login screen")).toBeInTheDocument());
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });
});

describe("Topbar — organization-level tenant selector", () => {
  const orgUser: AuthUser = { ...user, organization_level: true };
  const tenantRows = [
    { id: "t1", name: "Default", slug: "default", organization_id: "o1" },
    { id: "t2", name: "Research", slug: "rd", organization_id: "o1" },
  ];

  function mockLookups() {
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/organizations")
        return res({ items: [{ id: "o1", name: "AXIAM Corp", slug: "axiam-corp" }], total: 1 });
      if (url === "/api/v1/organizations/o1/tenants")
        return res({ items: tenantRows, total: tenantRows.length });
      if (url === "/api/v1/auth/me")
        return res({
          user: { ...orgUser, id: "u1" },
          permissions: ["*"],
          tenant_slug: "rd",
          org_slug: "axiam-corp",
        });
      return res({ items: [], total: 0 });
    });
  }

  async function openMenu(label: RegExp) {
    await userEvent.click(screen.getByText(label).closest("button")!);
    return screen.findByRole("menu", { name: "Tenant selector" });
  }

  it("shows the organization scope as current, and switching to a tenant re-reads /auth/me", async () => {
    useAuthStore.setState({
      user: orgUser,
      orgSlug: "axiam-corp",
      activeTenantId: null,
      activeTenantName: null,
    });
    mockLookups();
    renderTopbar();

    await openMenu(/axiam-corp \/ Organization/);
    expect(await screen.findByRole("menuitem", { name: /Organization/ })).toHaveAttribute(
      "aria-current",
      "true",
    );

    await userEvent.click(await screen.findByRole("menuitem", { name: /Research/ }));

    await waitFor(() => expect(useAuthStore.getState().activeTenantId).toBe("t2"));
    expect(useAuthStore.getState().activeTenantName).toBe("Research");
    await waitFor(() => expect(apiMock.get).toHaveBeenCalledWith("/api/v1/auth/me"));
    await waitFor(() => expect(useAuthStore.getState().isSwitchingTenant).toBe(false));
    // The menu closed on selection.
    expect(screen.queryByRole("menu", { name: "Tenant selector" })).not.toBeInTheDocument();
  });

  it("returns to the organization scope from a tenant", async () => {
    useAuthStore.setState({
      user: orgUser,
      orgSlug: "axiam-corp",
      activeTenantId: "t2",
      activeTenantName: "Research",
    });
    mockLookups();
    renderTopbar();

    await openMenu(/axiam-corp \/ Research/);
    const research = await screen.findByRole("menuitem", { name: /Research/ });
    expect(research).toHaveAttribute("aria-current", "true");
    await userEvent.click(screen.getByRole("menuitem", { name: /^Organization/ }));

    await waitFor(() => expect(useAuthStore.getState().activeTenantId).toBeNull());
    await waitFor(() => expect(useAuthStore.getState().isSwitchingTenant).toBe(false));
  });

  it("does not offer the organization scope to a principal confined to particular tenants", async () => {
    useAuthStore.setState({
      user: { ...orgUser, reachable_tenant_ids: ["t2"] },
      orgSlug: "axiam-corp",
      activeTenantId: "t2",
      activeTenantName: "Research",
    });
    mockLookups();
    renderTopbar();

    await openMenu(/axiam-corp \/ Research/);
    await screen.findByRole("menuitem", { name: /Research/ });
    expect(screen.queryByRole("menuitem", { name: /^Organization/ })).not.toBeInTheDocument();
  });

  // #1116: an operator is listed every organization, so the own one is picked
  // by id, never by its place in the list.
  it("asks for the tenants of the caller's own organization among several", async () => {
    useAuthStore.setState({
      user: { ...orgUser, org_id: "o1" },
      orgSlug: null,
    });
    mockLookups();
    const answer = apiMock.get.getMockImplementation()!;
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/organizations"
        ? res({
            items: [
              { id: "o9", name: "Acme", slug: "acme" },
              { id: "o1", name: "AXIAM Corp", slug: "axiam-corp" },
            ],
            total: 2,
          })
        : answer(url),
    );
    renderTopbar();

    await userEvent.click(screen.getByRole("button", { name: /Organization/ }));
    expect(await screen.findByText("Research")).toBeInTheDocument();
    expect(apiMock.get).not.toHaveBeenCalledWith(
      "/api/v1/organizations/o9/tenants",
      expect.anything(),
    );
  });

  it("keeps the menu, and says so, when no tenant is visible", async () => {
    useAuthStore.setState({ user: orgUser, orgSlug: "axiam-corp" });
    apiMock.get.mockResolvedValue(res({ items: [], total: 0 }));
    renderTopbar();

    await openMenu(/axiam-corp \/ Organization/);
    expect(await screen.findByText(/No other tenant is visible to you/)).toBeInTheDocument();
  });

  it("keeps the menu for one reachable tenant, without querying until it opens", async () => {
    useAuthStore.setState({
      user: { ...orgUser, permissions: ["users:list"], org_id: "o1" },
      orgSlug: "axiam-corp",
    });
    mockLookups();
    renderTopbar();

    await openMenu(/axiam-corp \/ Organization/);
    for (const [url] of apiMock.get.mock.calls) {
      expect(url).toBe("/api/v1/ciba/requests");
    }
  });
});

afterEach(() => {
  useAuthStore.setState({
    user: null,
    activeTenantId: null,
    activeTenantName: null,
    isAuthenticated: false,
    isInitializing: false,
    tenantSlug: null,
    orgSlug: null,
  });
});
