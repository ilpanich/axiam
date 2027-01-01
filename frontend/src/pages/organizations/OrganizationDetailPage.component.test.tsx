import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { OrganizationDetailPage } from "./OrganizationDetailPage";
import { SETTING_EFFECT } from "@/pages/settings/policyText";
import { makeClient } from "@/test/renderWithProviders";
import { setToastDispatch } from "@/hooks/useToast";
import type {
  Organization,
  Tenant,
  CaCertificate,
  SecuritySettings,
} from "@/services/organizations";
import { DEFAULT_CIMD_POLICY } from "@/services/settings";
import { useAuthStore, type AuthUser } from "@/stores/auth";

const org: Organization = {
  id: "o1",
  name: "Acme Corp",
  slug: "acme-corp",
  metadata: { description: "Widgets Inc" },
  created_at: "2026-01-01T00:00:00Z",
};

const tenants: Tenant[] = [
  {
    id: "t1",
    name: "Prod",
    slug: "prod",
    status: "Active",
    metadata: { description: "Production" },
    organization_id: "o1",
    created_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "t2",
    name: "Staging",
    slug: "staging",
    status: "Active",
    organization_id: "o1",
    created_at: "2026-01-02T00:00:00Z",
  },
];

const certs: CaCertificate[] = [
  {
    id: "c1",
    organization_id: "o1",
    subject: "CN=Root CA",
    fingerprint: "abcdef0123456789deadbeef",
    public_cert_pem: "PEM",
    key_algorithm: "Rsa4096",
    status: "Active",
    not_before: "2026-01-01T00:00:00Z",
    not_after: "2027-01-01T00:00:00Z",
  },
  {
    id: "c2",
    organization_id: "o1",
    subject: "CN=Old CA",
    fingerprint: "1111222233334444",
    public_cert_pem: "PEM",
    key_algorithm: "Ed25519",
    status: "Revoked",
    not_before: "2025-01-01T00:00:00Z",
    not_after: "2026-01-01T00:00:00Z",
  },
];

const settings: SecuritySettings = {
  id: "s1",
  scope: "Org",
  scope_id: "o1",
  password: {
    min_length: 8,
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
    lockout_duration_secs: 900,
    lockout_backoff_multiplier: 2,
    max_lockout_duration_secs: 3600,
  },
  token: {
    access_token_lifetime_secs: 900,
    refresh_token_lifetime_secs: 604800,
  },
  email: {
    email_verification_required: true,
    email_verification_grace_period_hours: 24,
  },
  certificate: { default_cert_validity_days: 365, max_cert_validity_days: 730 },
  notification: { admin_notifications_enabled: true },
  opaque: {
    opaque_mode: "optional",
    opaque_suite: "ristretto255_sha512",
    opaque_ksf: "argon2id",
  },
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
};

/**
 * The same organization with a Phase 21 posture written through the API — the
 * state finding A destroyed. Every value here differs from the server's own
 * default, so a payload assertion cannot pass by coincidence.
 */
const settingsWithOidc: SecuritySettings = {
  ...settings,
  oidc: {
    sensitive_scopes_enabled: true,
    default_locale: "it",
    saml_idp_enabled: true,
    dynamic_registration: "anonymous",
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

/**
 * Route GET calls by exact URL to the payloads a test cares about. Any
 * unspecified URL resolves to an empty list so unrelated queries stay quiet.
 */
function routeGet(map: Record<string, unknown>) {
  apiMock.get.mockImplementation((url: string) => {
    if (url in map) return Promise.resolve(res(map[url]));
    return Promise.resolve(res([]));
  });
}

const URLS = {
  org: "/api/v1/organizations/o1",
  tenants: "/api/v1/organizations/o1/tenants",
  certs: "/api/v1/organizations/o1/ca-certificates",
  settings: "/api/v1/organizations/o1/settings",
};

function renderDetail() {
  const client = makeClient();
  const router = createMemoryRouter(
    [
      { path: "/organizations", element: <div>Organizations list</div> },
      { path: "/organizations/:orgId", element: <OrganizationDetailPage /> },
      {
        path: "/organizations/:orgId/tenants/:tenantId",
        element: <div>Tenant detail screen</div>,
      },
    ],
    { initialEntries: ["/organizations/o1"] }
  );
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}

/**
 * Sign in as the organization's own, unrestricted administrator.
 *
 * The Settings and Email tabs are drawn only for a principal that can act on
 * the whole organization (`useCanActOnOrganization`), because the server's
 * organization settings and email-config handlers call
 * `require_organization_principal` (SA-02, review QR9-1). The tests below that
 * open the Settings tab exercise that administrator. `permissions` is empty by
 * default so the Email tab stays permission-gated exactly as before.
 */
function signIn(overrides: Partial<AuthUser> = {}) {
  useAuthStore.setState({
    user: {
      id: "u1",
      username: "org-admin",
      email: "org-admin@acme.test",
      permissions: [],
      tenant_id: "org-tenant",
      principal_tenant_id: "org-tenant",
      org_id: "o1",
      organization_level: true,
      ...overrides,
    },
    isAuthenticated: true,
    isInitializing: false,
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  signIn();
});

describe("OrganizationDetailPage — organization-wide tabs (QR9-1)", () => {
  const EMAIL_URL = "/api/v1/organizations/o1/email-config";

  it("hides Settings and Email from an organization principal confined to particular tenants", async () => {
    // It may hold `email_config:read`, but the server refuses it the
    // organization's settings and email configuration on standing: its roles
    // are restricted to particular tenants of the organization.
    signIn({
      permissions: ["email_config:read"],
      reachable_tenant_ids: ["t1"],
    });
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await screen.findByText("Widgets Inc");
    expect(screen.getByRole("tab", { name: "Tenants" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Settings" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Email" })).not.toBeInTheDocument();
    const fetched = apiMock.get.mock.calls.map((c) => c[0]);
    expect(fetched).not.toContain(URLS.settings);
    expect(fetched).not.toContain(EMAIL_URL);
  });

  it("hides Settings and Email from a tenant principal", async () => {
    signIn({
      permissions: ["*"],
      tenant_id: "t1",
      principal_tenant_id: "t1",
      organization_level: false,
    });
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await screen.findByText("Widgets Inc");
    expect(screen.queryByRole("tab", { name: "Settings" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Email" })).not.toBeInTheDocument();
  });

  it("offers Settings and Email to an unrestricted organization administrator", async () => {
    signIn({ permissions: ["*"] });
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await screen.findByText("Widgets Inc");
    expect(screen.getByRole("tab", { name: "Settings" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Email" })).toBeInTheDocument();
  });
});

describe("OrganizationDetailPage — header & tenants tab", () => {
  it("shows a loading placeholder while the organization is fetching", () => {
    apiMock.get.mockReturnValue(new Promise(() => {}));
    renderDetail();
    expect(screen.getByText("Loading...")).toBeInTheDocument();
  });

  it("renders the org name, description and its tenants", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    expect(await screen.findAllByText("Acme Corp")).not.toHaveLength(0);
    expect(screen.getByText("Widgets Inc")).toBeInTheDocument();
    expect(await screen.findByText("Prod")).toBeInTheDocument();
    expect(screen.getByText("Staging")).toBeInTheDocument();
  });

  it("navigates to tenant detail when a tenant name is clicked", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Prod" }));
    expect(await screen.findByText("Tenant detail screen")).toBeInTheDocument();
  });

  it("shows the empty state when there are no tenants", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: [] });
    renderDetail();
    expect(await screen.findByText("No tenants yet.")).toBeInTheDocument();
  });

  it("validates that name and slug are required before creating a tenant", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: /New Tenant/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "   ");
    await userEvent.type(within(dialog).getByLabelText("Slug *"), "   ");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Name and slug are required.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("creates a tenant, auto-slugifying the name, and closes the dialog", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    apiMock.post.mockResolvedValue(res({ id: "t3", name: "QA", slug: "qa" }));
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: /New Tenant/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "QA Env");
    expect(within(dialog).getByLabelText("Slug *")).toHaveValue("qa-env");
    await userEvent.type(within(dialog).getByLabelText("Description"), "test env");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.tenants, {
        name: "QA Env",
        slug: "qa-env",
        metadata: { description: "test env" },
      })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("surfaces a create-tenant error from the service", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    apiMock.post.mockRejectedValue(new Error("Slug taken"));
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: /New Tenant/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Dup");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Slug taken")).toBeInTheDocument();
  });

  it("edits a tenant, pre-filling from its metadata", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    apiMock.put.mockResolvedValue(res({ ...tenants[0], name: "Prod 2" }));
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Edit Prod" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("Name *")).toHaveValue("Prod");
    expect(within(dialog).getByLabelText("Description")).toHaveValue("Production");
    const name = within(dialog).getByLabelText("Name *");
    await userEvent.clear(name);
    await userEvent.type(name, "Prod 2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants/t1", {
        name: "Prod 2",
        slug: "prod-2",
        metadata: { description: "Production" },
      })
    );
  });

  it("validates a blank name when editing a tenant", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Edit Prod" }));
    const dialog = screen.getByRole("dialog");
    // Clearing the name auto-slugifies to an empty slug too; submit the form
    // node directly to bypass native `required` and hit the JS validation.
    await userEvent.clear(within(dialog).getByLabelText("Name *"));
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Name and slug are required.")).toBeInTheDocument();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("surfaces an edit-tenant error from the service", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    apiMock.put.mockRejectedValue(new Error("Update failed"));
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Edit Staging" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Changes" }));
    expect(await screen.findByText("Update failed")).toBeInTheDocument();
  });

  it("deletes a tenant after confirmation", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    apiMock.delete.mockResolvedValue(res(undefined));
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Delete Staging" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Delete Tenant/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/organizations/o1/tenants/t2")
    );
  });
});

describe("OrganizationDetailPage — CA certificates tab", () => {
  async function goToCerts() {
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "CA Certificates" }));
  }

  it("lists the CA certificates", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    await goToCerts();
    expect(await screen.findByText("CN=Root CA")).toBeInTheDocument();
    expect(screen.getByText("CN=Old CA")).toBeInTheDocument();
  });

  it("shows the empty state when there are no certificates", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: [] });
    await goToCerts();
    expect(await screen.findByText("No CA certificates yet.")).toBeInTheDocument();
  });

  it("requires a subject when generating (JS validation branch)", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    await goToCerts();
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    const dialog = screen.getByRole("dialog");
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Subject is required.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("rejects a validity of less than one day", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    await goToCerts();
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=New");
    fireEvent.change(within(dialog).getByLabelText("Validity (days)"), {
      target: { value: "0" },
    });
    fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText("Validity must be at least 1 day.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("generates a certificate and reveals the one-time private key", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    apiMock.post.mockResolvedValue(
      res({ ...certs[0], id: "c3", private_key_pem: "-----BEGIN KEY-----xyz" })
    );
    await goToCerts();
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=New Root");
    await userEvent.selectOptions(
      within(dialog).getByLabelText("Key Algorithm"),
      "Ed25519"
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.certs, {
        subject: "CN=New Root",
        key_algorithm: "Ed25519",
        validity_days: 365,
      })
    );
    const secret = await screen.findByRole("alertdialog");
    expect(within(secret).getByText("CA Certificate Generated")).toBeInTheDocument();
    expect(within(secret).getByText("-----BEGIN KEY-----xyz")).toBeInTheDocument();
    await userEvent.click(
      within(secret).getByRole("button", { name: "I've saved this information" })
    );
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  });

  it("surfaces a generate error from the service", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    apiMock.post.mockRejectedValue(new Error("CA limit reached"));
    await goToCerts();
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=Fail");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    expect(await screen.findByText("CA limit reached")).toBeInTheDocument();
  });

  // ─── Import (BYOK) ────────────────────────────────────────────────────────

  const CERT_PEM =
    "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----";
  const KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMC4fake\n-----END PRIVATE KEY-----";

  async function openImport() {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    await goToCerts();
    await userEvent.click(await screen.findByRole("button", { name: /Import CA/ }));
    return screen.getByRole("dialog");
  }

  it("imports a CA with its private key", async () => {
    // The case an organization with an offline or HSM-held root needs: AXIAM in
    // the chain rather than at the top of it. Nothing about the certificate is
    // named in the request — subject, validity and algorithm all come from the
    // certificate server-side.
    const dialog = await openImport();
    apiMock.post.mockResolvedValue(res({ ...certs[0], id: "c9" }));

    await userEvent.type(
      within(dialog).getByLabelText("CA certificate (PEM) *"),
      CERT_PEM
    );
    await userEvent.type(within(dialog).getByLabelText("Private key (PEM)"), KEY_PEM);
    await userEvent.click(within(dialog).getByRole("button", { name: "Import" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(`${URLS.certs}/import`, {
        public_cert_pem: CERT_PEM,
        private_key_pem: KEY_PEM,
      })
    );
  });

  it("imports a CA with no key at all, as a trust anchor", async () => {
    // Absent rather than empty: an empty string is not a key, and sending one
    // would ask the custodian to store nothing under a CA that lists as
    // issuable.
    const dialog = await openImport();
    apiMock.post.mockResolvedValue(res({ ...certs[0], id: "c9" }));

    await userEvent.type(
      within(dialog).getByLabelText("CA certificate (PEM) *"),
      CERT_PEM
    );
    await userEvent.click(within(dialog).getByRole("button", { name: "Import" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(`${URLS.certs}/import`, {
        public_cert_pem: CERT_PEM,
      })
    );
  });

  it("refuses something that is not a PEM certificate before sending it", async () => {
    const dialog = await openImport();
    await userEvent.type(
      within(dialog).getByLabelText("CA certificate (PEM) *"),
      "just some text"
    );
    fireEvent.submit(dialog.querySelector("form")!);

    expect(
      await screen.findByText(/Paste the PEM-encoded CA certificate/)
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("refuses something that is not a PEM key before sending it", async () => {
    const dialog = await openImport();
    await userEvent.type(
      within(dialog).getByLabelText("CA certificate (PEM) *"),
      CERT_PEM
    );
    await userEvent.type(
      within(dialog).getByLabelText("Private key (PEM)"),
      "not a key"
    );
    fireEvent.submit(dialog.querySelector("form")!);

    expect(
      await screen.findByText(/private key must be PEM-encoded/)
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("surfaces the server's refusal of a mismatched key", async () => {
    // Everything beyond "is this PEM" is checked server-side, so this is the
    // path an operator actually meets — and the message has to reach them.
    const dialog = await openImport();
    apiMock.post.mockRejectedValue({
      response: {
        status: 400,
        data: {
          message:
            "the supplied private key does not match the supplied CA certificate",
        },
      },
    });

    await userEvent.type(
      within(dialog).getByLabelText("CA certificate (PEM) *"),
      CERT_PEM
    );
    await userEvent.type(within(dialog).getByLabelText("Private key (PEM)"), KEY_PEM);
    await userEvent.click(within(dialog).getByRole("button", { name: "Import" }));

    expect(await screen.findByText(/does not match/)).toBeInTheDocument();
  });

  it("shows where each CA's key is held", async () => {
    routeGet({
      [URLS.org]: org,
      [URLS.certs]: [
        { ...certs[0], key_custody: "vault" },
        { ...certs[1], key_custody: "external" },
      ],
    });
    await goToCerts();

    expect(await screen.findByText("In Vault")).toBeInTheDocument();
    expect(screen.getByText("Not held")).toBeInTheDocument();
  });

  it("revokes an active certificate after confirmation", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: certs });
    apiMock.post.mockResolvedValue(res(undefined));
    await goToCerts();
    await userEvent.click(await screen.findByRole("button", { name: "Revoke CN=Root CA" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Revoke Certificate/)).toBeInTheDocument();
    // ConfirmDialog uses its default confirm label ("Delete") here.
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/organizations/o1/ca-certificates/c1/revoke"
      )
    );
  });
});

describe("OrganizationDetailPage — settings tab", () => {
  async function goToSettings() {
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "Settings" }));
  }

  it("shows a loading state until settings resolve", async () => {
    apiMock.get.mockImplementation((url: string) => {
      if (url === URLS.org) return Promise.resolve(res(org));
      if (url === URLS.settings) return new Promise(() => {});
      return Promise.resolve(res([]));
    });
    await goToSettings();
    expect(await screen.findByText("Loading settings...")).toBeInTheDocument();
  });

  it("seeds the form from settings and edits/saves the full payload", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    expect(minLen).toHaveValue(8);
    fireEvent.change(minLen, { target: { value: "10" } });
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({ min_length: 10, mfa_enforced: false })
      )
    );
    expect(await screen.findByText("Settings saved successfully.")).toBeInTheDocument();
    // Dirty flag clears after save.
    await waitFor(() =>
      expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument()
    );
  });

  // The bug this guards: the frontend's SetOrgSettings had no opaque_* keys, so
  // every save from this form omitted them — and the backend defaults them to
  // `disabled` — silently turning OPAQUE off org-wide whenever an admin edited
  // an unrelated field.
  it("carries the loaded OPAQUE policy through a save that never touches it", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith(
      URLS.settings,
      expect.objectContaining({
        opaque_mode: "optional",
        opaque_suite: "ristretto255_sha512",
        opaque_ksf: "argon2id",
      })
    );
  });

  // Finding A. The frontend's SetOrgSettings had no OIDC keys, so every save
  // from this form omitted nine `#[serde(default)]` fields — and this PUT
  // replaces the whole row, then clamps every tenant against what it wrote. So
  // editing a password rule turned dynamic client registration and client ID
  // metadata documents off org-wide and discarded each tenant's own posture,
  // with nothing in the response to say so. Same shape as the OPAQUE bug
  // above, seven fields wider and with a cascade behind it.
  it("carries the loaded OIDC policy through a save that never touches it", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settingsWithOidc });
    apiMock.put.mockResolvedValue(res(settingsWithOidc));
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith(
      URLS.settings,
      expect.objectContaining({
        min_length: 10,
        sensitive_scopes_enabled: true,
        default_locale: "it",
        saml_idp_enabled: true,
        dynamic_registration: "anonymous",
        dcr_allowed_scopes: ["openid", "profile"],
        dcr_allowed_redirect_hosts: ["*.example.com"],
        external_client_allowed_resources: ["https://mcp.example.com/mcp"],
        dcr_max_clients: 5,
        dcr_unused_client_ttl_days: 7,
        cimd: settingsWithOidc.oidc!.cimd,
      })
    );
  });

  // The other half: a settings row written before the OIDC block carries no
  // `oidc` at all, and an `undefined` in the body would be dropped and land
  // back on the server's default anyway. Going through `readOidcPolicy` sends
  // that default explicitly, so what the form writes is never a surprise.
  it("sends the server's own defaults when the response carries no OIDC block", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith(
      URLS.settings,
      expect.objectContaining({
        sensitive_scopes_enabled: false,
        default_locale: null,
        saml_idp_enabled: false,
        dynamic_registration: "disabled",
        dcr_allowed_scopes: [],
        dcr_allowed_redirect_hosts: [],
        external_client_allowed_resources: [],
        dcr_max_clients: 20,
        dcr_unused_client_ttl_days: 30,
        cimd: DEFAULT_CIMD_POLICY,
      })
    );
  });

  // P23W4-07. The org baseline is the only place either surface can be turned
  // ON (both are disable-only for a tenant), and a save must carry the one it
  // did not touch.
  it("switches the SAML IdP and SSF surfaces on at the organization", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settingsWithOidc });
    apiMock.put.mockResolvedValue(res(settingsWithOidc));
    await goToSettings();
    const ssf = await screen.findByLabelText(/Shared Signals Framework transmitter/, {
      exact: false,
    });
    expect(ssf).not.toBeChecked();
    expect(
      screen.getByLabelText(/SAML 2.0 identity provider/, { exact: false })
    ).toBeChecked();
    await userEvent.click(ssf);
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put).toHaveBeenCalledWith(
      URLS.settings,
      expect.objectContaining({ saml_idp_enabled: true, ssf_enabled: true })
    );
  });

  // Finding C. The DCR card shipped only on the tenant settings page, where
  // `dynamic_registration` is tighten-only against a baseline that defaults to
  // `disabled` — so before this section existed, nothing in the console could
  // put an organization on a rung above `disabled` and the tenant card could
  // only ever turn things off.
  it("edits the organization's dynamic-registration baseline and sends it", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settingsWithOidc });
    apiMock.put.mockResolvedValue(res(settingsWithOidc));
    await goToSettings();

    const mode = await screen.findByLabelText("Self-registration mode");
    expect(mode).toHaveValue("anonymous");
    await userEvent.selectOptions(mode, "initial_access_token");
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({
          dynamic_registration: "initial_access_token",
          external_client_allowed_resources: ["https://mcp.example.com/mcp"],
        })
      )
    );
  });

  it("edits the organization's CIMD posture and sends it whole", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settingsWithOidc });
    apiMock.put.mockResolvedValue(res(settingsWithOidc));
    await goToSettings();

    const publishers = await screen.findByLabelText(
      "Trusted publisher domains (one per line)"
    );
    expect(publishers).toHaveValue("mcp.example.com");
    fireEvent.change(publishers, {
      target: { value: "mcp.example.com\n*.partner.example" },
    });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({
          cimd: {
            ...settingsWithOidc.oidc!.cimd,
            trusted_client_id_domains: [
              "mcp.example.com",
              "*.partner.example",
            ],
          },
        })
      )
    );
  });

  // This is the only surface in the console where `enabled` can be turned on,
  // so it is also the only one where the D3 interlock is met on the way in
  // rather than in a 400 body.
  it("blocks the save while the organization posture carries a refusal", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settingsWithOidc });
    await goToSettings();

    fireEvent.change(
      await screen.findByLabelText("Trusted publisher domains (one per line)"),
      { target: { value: "*" } }
    );

    expect(
      await screen.findByText(/"\*" matches every host/)
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save Settings" })).toBeDisabled();
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("seeds the OPAQUE selects from the loaded baseline", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    await goToSettings();
    expect(await screen.findByLabelText("Mode")).toHaveValue("optional");
    expect(screen.getByLabelText("Key-stretching function")).toHaveValue("argon2id");
  });

  it("saves a changed OPAQUE mode and warns before requiring it", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    const mode = await screen.findByLabelText("Mode");
    await userEvent.selectOptions(mode, "required");

    expect(
      await screen.findByText(/locks out anyone without a registration/)
    ).toBeInTheDocument();
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({ opaque_mode: "required" })
      )
    );
  });

  it("prefers the server's rejection reason over the transport message", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockRejectedValue({
      message: "Request failed with status code 400",
      response: {
        status: 400,
        data: {
          error: "validation_error",
          message: "opaque_mode is set but no OPAQUE keys are configured",
        },
      },
    });
    await goToSettings();
    const mode = await screen.findByLabelText("Mode");
    await userEvent.selectOptions(mode, "required");
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    expect(
      await screen.findByText("opaque_mode is set but no OPAQUE keys are configured")
    ).toBeInTheDocument();
  });

  it("words a 409 that lost to a directory enable as changed elsewhere — reload", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockRejectedValue({
      message: "Request failed with status code 409",
      response: { status: 409, data: { error: "conflict", message: "the tenant's directory or its opaque_mode changed since this request read them; reload and retry" } },
    });
    await goToSettings();
    const mode = await screen.findByLabelText("Mode");
    await userEvent.selectOptions(mode, "required");
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));

    expect(
      await screen.findByText("Changed by someone else — reload and try again.")
    ).toBeInTheDocument();
  });

  it("toggles a checkbox to mark the form dirty", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    await goToSettings();
    const mfa = await screen.findByLabelText("Enforce MFA for all users");
    expect(mfa).not.toBeChecked();
    await userEvent.click(mfa);
    expect(mfa).toBeChecked();
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();
  });

  it("surfaces a save error from the service", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockRejectedValue(new Error("Too permissive"));
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    expect(await screen.findByText("Too permissive")).toBeInTheDocument();
  });

  it("guards an in-page tab switch away from dirty settings and discards on confirm", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings, [URLS.tenants]: tenants });
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await screen.findByText("Unsaved changes");

    // Attempt to switch to the Tenants tab — the guard dialog intercepts.
    await userEvent.click(screen.getByRole("tab", { name: "Tenants" }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    // Now on the tenants tab.
    expect(await screen.findByText("Prod")).toBeInTheDocument();
  });

  it("keeps editing when the tab-switch guard is dismissed", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings, [URLS.tenants]: tenants });
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await screen.findByText("Unsaved changes");
    await userEvent.click(screen.getByRole("tab", { name: "Tenants" }));
    await userEvent.click(await screen.findByRole("button", { name: "Keep editing" }));
    // Still on settings, still dirty.
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("blocks route navigation away while dirty and proceeds on discard", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await screen.findByText("Unsaved changes");

    // Click the breadcrumb link to leave the page — useBlocker intercepts.
    await userEvent.click(screen.getByRole("link", { name: "Organizations" }));
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(await screen.findByText("Organizations list")).toBeInTheDocument();
  });

  it("resets the route-navigation blocker when 'Keep editing' is chosen", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");
    fireEvent.change(minLen, { target: { value: "10" } });
    await screen.findByText("Unsaved changes");
    await userEvent.click(screen.getByRole("link", { name: "Organizations" }));
    await screen.findByText("Discard unsaved changes?");
    await userEvent.click(screen.getByRole("button", { name: "Keep editing" }));
    // Stayed on the settings tab.
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    expect(screen.queryByText("Organizations list")).not.toBeInTheDocument();
  });

  it("asks the browser to confirm closing the tab while settings are dirty, and only then", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    await goToSettings();
    const minLen = await screen.findByLabelText("Minimum length");

    const clean = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(clean);
    expect(clean.defaultPrevented).toBe(false);

    fireEvent.change(minLen, { target: { value: "10" } });
    await screen.findByText("Unsaved changes");
    const dirty = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(dirty);
    expect(dirty.defaultPrevented).toBe(true);
  });

  it("sends the pending-deletion window and the WebAuthn user-verification level that were edited", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    fireEvent.change(await screen.findByLabelText("Pending-deletion window (days)"), {
      target: { value: "45" },
    });
    await userEvent.selectOptions(
      screen.getByLabelText("User verification"),
      "required",
    );
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({
          deletion_grace_period_days: 45,
          webauthn_user_verification: "required",
        })
      )
    );
  });

  it("edits every settings field and submits the fully-updated payload", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    await screen.findByLabelText("Minimum length");

    const num: [string, string][] = [
      ["Minimum length", "12"],
      ["Password history count", "3"],
      ["MFA challenge lifetime (seconds)", "120"],
      ["Max failed login attempts", "10"],
      ["Lockout duration (seconds)", "600"],
      ["Lockout backoff multiplier", "3"],
      ["Max lockout duration (seconds)", "7200"],
      ["Access token lifetime (seconds)", "600"],
      ["Refresh token lifetime (seconds)", "1209600"],
      ["Verification grace period (hours)", "48"],
      ["Default certificate validity (days)", "90"],
      ["Max certificate validity (days)", "365"],
    ];
    for (const [label, value] of num) {
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    }

    const checks = [
      "Require uppercase letter",
      "Require lowercase letter",
      "Require digit",
      "Require symbol",
      "Check against breach database (HIBP)",
      "Enforce MFA for all users",
      "Require email verification",
      "Enable admin notifications",
    ];
    for (const label of checks) {
      await userEvent.click(screen.getByLabelText(label));
    }

    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        URLS.settings,
        expect.objectContaining({
          min_length: 12,
          password_history_count: 3,
          mfa_challenge_lifetime_secs: 120,
          max_failed_login_attempts: 10,
          lockout_duration_secs: 600,
          lockout_backoff_multiplier: 3,
          max_lockout_duration_secs: 7200,
          access_token_lifetime_secs: 600,
          refresh_token_lifetime_secs: 1209600,
          email_verification_grace_period_hours: 48,
          default_cert_validity_days: 90,
          max_cert_validity_days: 365,
          require_uppercase: false,
          require_symbols: true,
          mfa_enforced: true,
          email_verification_required: false,
          admin_notifications_enabled: false,
        })
      )
    );
  });
});

describe("OrganizationDetailPage — S-7b server certificate names", () => {
  const withNames: SecuritySettings = {
    ...settings,
    certificate: {
      ...settings.certificate,
      server_cert_allowed_names: [".lakeside.internal", "10.0.0.0/8"],
    },
  };

  async function goToSettings() {
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "Settings" }));
  }

  function card() {
    return screen
      .getByRole("heading", { name: "Server Certificate Names" })
      .closest(".glass-card") as HTMLElement;
  }

  // The regression this card closes: SetOrgSettings had no such key, this PUT
  // replaces the whole row, and the server stores an absent list as `[]` — so
  // a save of any other setting emptied the organization's allow-list and,
  // through `reconcile_tenant_overrides`, every tenant's.
  it("carries the stored list through a save that never touches it", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: withNames });
    apiMock.put.mockResolvedValue(res(withNames));
    await goToSettings();
    fireEvent.change(await screen.findByLabelText("Minimum length"), {
      target: { value: "10" },
    });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1]).toMatchObject({
      min_length: 10,
      server_cert_allowed_names: [".lakeside.internal", "10.0.0.0/8"],
    });
  });

  it("I4 twin: with no list, the body carries the empty list the server already stores", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: settings });
    apiMock.put.mockResolvedValue(res(settings));
    await goToSettings();
    await screen.findByRole("heading", { name: "Server Certificate Names" });
    expect(within(card()).getAllByText(/Empty — every Server certificate request is refused/).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText("Minimum length"), { target: { value: "10" } });
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1].server_cert_allowed_names).toEqual([]);
  });

  it("explains the three forms, the empty rule and that tenants may only narrow", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: withNames });
    await goToSettings();
    await screen.findByRole("heading", { name: "Server Certificate Names" });
    const c = card();
    expect(c).toHaveTextContent(/strictly below/);
    expect(c).toHaveTextContent(/An empty list refuses every Server certificate request/);
    expect(c).toHaveTextContent(/may only remove an entry or narrow one/);
    expect(c).toHaveTextContent(/Stored baseline, as the server reads it back/);
  });

  it("edits the baseline row by row and marks the form dirty", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: withNames });
    apiMock.put.mockResolvedValue(res(withNames));
    await goToSettings();
    await screen.findByRole("heading", { name: "Server Certificate Names" });
    const c = card();
    expect(within(c).getByLabelText("Allowed name 1")).toHaveValue(".lakeside.internal");
    await userEvent.click(within(c).getByRole("button", { name: "Add entry" }));
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument();
    await userEvent.type(within(c).getByLabelText("Allowed name 3"), "  gateway.lakeside.internal ");
    await userEvent.click(within(c).getByRole("button", { name: "Add entry" })); // a blank row
    await userEvent.click(within(c).getByRole("button", { name: "Remove allowed name 2" }));
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    await waitFor(() => expect(apiMock.put).toHaveBeenCalledTimes(1));
    expect(apiMock.put.mock.calls[0][1].server_cert_allowed_names).toEqual([
      ".lakeside.internal",
      "gateway.lakeside.internal",
    ]);
  });

  it("shows the server's refusal of a malformed entry verbatim", async () => {
    routeGet({ [URLS.org]: org, [URLS.settings]: withNames });
    const message =
      'server_cert_allowed_names: "10.0.0.1/8" has host bits set; write 10.0.0.0/8';
    apiMock.put.mockRejectedValue({
      message: "Request failed with status code 400",
      response: { status: 400, data: { error: "validation_error", message } },
    });
    await goToSettings();
    await screen.findByRole("heading", { name: "Server Certificate Names" });
    const c = card();
    const second = within(c).getByLabelText("Allowed name 2");
    await userEvent.clear(second);
    await userEvent.type(second, "10.0.0.1/8");
    await userEvent.click(screen.getByRole("button", { name: "Save Settings" }));
    expect(await screen.findByText(message)).toBeInTheDocument();
    // Sent as typed — no client-side canonicalisation.
    expect(apiMock.put.mock.calls[0][1].server_cert_allowed_names).toEqual([
      ".lakeside.internal",
      "10.0.0.1/8",
    ]);
  });
});

describe("OrganizationDetailPage — small branches", () => {
  it("resets and closes the create-tenant dialog on cancel", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: /New Tenant/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name *"), "Temp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    // Reopening starts blank (state was reset).
    await userEvent.click(screen.getByRole("button", { name: /New Tenant/ }));
    expect(within(screen.getByRole("dialog")).getByLabelText("Name *")).toHaveValue("");
  });

  it("renders an Expired CA certificate with the neutral badge", async () => {
    const expired: CaCertificate = { ...certs[0], id: "c9", subject: "CN=Expired CA", status: "Expired" };
    routeGet({ [URLS.org]: org, [URLS.certs]: [expired] });
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "CA Certificates" }));
    expect(await screen.findByText("CN=Expired CA")).toBeInTheDocument();
  });

  it("generates a certificate with the default RSA algorithm and no reveal when no key is returned", async () => {
    routeGet({ [URLS.org]: org, [URLS.certs]: [] });
    // Response without private_key_pem — the reveal modal must NOT open.
    apiMock.post.mockResolvedValue(res({ ...certs[0], id: "c8", private_key_pem: "" }));
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "CA Certificates" }));
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=RSA CA");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(URLS.certs, {
        subject: "CN=RSA CA",
        key_algorithm: "Rsa4096",
        validity_days: 365,
      })
    );
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  });
});

// ─── mTLS trust anchors, key custody, and the ways out of a dialog ────────────
//
// Two CA actions were untested end-to-end, and both are ones whose *report* is
// the feature: the mTLS toggle changes what the next boot trusts, so a silent
// flip leaves an operator debugging a device against a server that has not
// been told about the CA; and a custody migration is the only alternative to
// re-issuing every leaf under a trust anchor.

describe("OrganizationDetailPage — CA trust anchors and key custody", () => {
  afterEach(() => {
    setToastDispatch(null);
  });

  async function goToCerts(certList: unknown[]) {
    routeGet({ [URLS.org]: org, [URLS.certs]: certList });
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "CA Certificates" }));
  }

  it("says the trust change applies at the next start rather than now", async () => {
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.put.mockResolvedValue(
      res({
        ca_certificate_id: "c1",
        mtls_trust_anchor: true,
        restart_required: true,
        message: "CN=Root CA will be trusted for mTLS after the next restart.",
      })
    );
    await goToCerts(certs);

    await userEvent.click(
      await screen.findByRole("button", { name: "Trust CN=Root CA for mTLS" })
    );

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        "/api/v1/organizations/o1/ca-certificates/c1/mtls-trust-anchor",
        { enabled: true }
      )
    );
    expect(toastSpy).toHaveBeenCalledWith({
      description: "CN=Root CA will be trusted for mTLS after the next restart.",
      variant: "default",
    });
  });

  it("marks withdrawing a trust anchor as the destructive direction", async () => {
    // Removing a root is the change that can lock working devices out, so it
    // is reported differently from adding one.
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.put.mockResolvedValue(
      res({
        ca_certificate_id: "c1",
        mtls_trust_anchor: false,
        restart_required: true,
        message: "CN=Root CA will no longer be trusted for mTLS.",
      })
    );
    await goToCerts([{ ...certs[0], mtls_trust_anchor: true }]);

    await userEvent.click(
      await screen.findByRole("button", {
        name: "Stop trusting CN=Root CA for mTLS",
      })
    );

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        "/api/v1/organizations/o1/ca-certificates/c1/mtls-trust-anchor",
        { enabled: false }
      )
    );
    expect(toastSpy).toHaveBeenCalledWith({
      description: "CN=Root CA will no longer be trusted for mTLS.",
      variant: "destructive",
    });
  });

  it("refuses to offer a revoked CA as a trust anchor", async () => {
    // A revoked CA in the client trust store would let a certificate the
    // operator has already disowned authenticate a client.
    await goToCerts(certs);
    expect(
      await screen.findByRole("button", { name: "Trust CN=Old CA for mTLS" })
    ).toBeDisabled();
  });

  it("reports the server's reason when a trust change is refused", async () => {
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.put.mockRejectedValue({
      response: {
        status: 409,
        data: { message: "This CA holds no key usable as a trust anchor" },
      },
    });
    await goToCerts(certs);

    await userEvent.click(
      await screen.findByRole("button", { name: "Trust CN=Root CA for mTLS" })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "This CA holds no key usable as a trust anchor",
        variant: "destructive",
      })
    );
  });

  it("moves a database-held signing key to Vault and names both ends", async () => {
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.post.mockResolvedValue(
      res({
        ca_certificate_id: "c1",
        previous_custody: "database",
        key_custody: "vault",
        key_locator: "axiam/ca/c1",
      })
    );
    await goToCerts([{ ...certs[0], key_custody: "database" }]);

    await userEvent.click(
      await screen.findByRole("button", {
        name: "Move the signing key for CN=Root CA out of the database",
      })
    );

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/organizations/o1/ca-certificates/c1/migrate-custody"
      )
    );
    expect(toastSpy).toHaveBeenCalledWith({
      description:
        "Signing key moved from In database to In Vault. Effective immediately.",
    });
  });

  it("offers the migration only where it would improve custody", async () => {
    // `external` has no key to move, and `vault_pki` never hands its key over
    // — which is the stronger property, not one to migrate away from.
    await goToCerts([
      { ...certs[0], key_custody: "vault" },
      { ...certs[1], id: "c3", subject: "CN=External CA", key_custody: "external" },
    ]);
    await screen.findByText("CN=Root CA");

    expect(
      screen.queryByRole("button", { name: /Move the signing key/ })
    ).not.toBeInTheDocument();
  });

  it("reports the server's reason when a custody migration is refused", async () => {
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.post.mockRejectedValue({
      response: {
        status: 503,
        data: { message: "Vault is not configured for this deployment" },
      },
    });
    await goToCerts([{ ...certs[0], key_custody: "database" }]);

    await userEvent.click(
      await screen.findByRole("button", {
        name: "Move the signing key for CN=Root CA out of the database",
      })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "Vault is not configured for this deployment",
        variant: "destructive",
      })
    );
  });

  it("shows a CA's details and closes them again", async () => {
    await goToCerts(certs);
    await userEvent.click(
      await screen.findByRole("button", { name: "View CN=Root CA" })
    );
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("abcdef0123456789deadbeef")).toBeInTheDocument();

    await userEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
  });

  it("discards a half-filled generate form when dismissed", async () => {
    await goToCerts([]);
    await userEvent.click(
      await screen.findByRole("button", { name: /Generate Certificate/ })
    );
    let dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText(/^Subject/), "CN=Scratch");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(
      screen.getByRole("button", { name: /Generate Certificate/ })
    );
    dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText(/^Subject/)).toHaveValue("");
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("discards a half-filled import form when dismissed", async () => {
    await goToCerts([]);
    await userEvent.click(await screen.findByRole("button", { name: /Import CA/ }));
    let dialog = screen.getByRole("dialog");
    const pem = within(dialog).getByLabelText("CA certificate (PEM) *");
    await userEvent.type(pem, "not-a-pem");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );

    await userEvent.click(screen.getByRole("button", { name: /Import CA/ }));
    dialog = screen.getByRole("dialog");
    expect(within(dialog).getByLabelText("CA certificate (PEM) *")).toHaveValue("");
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("cancels a revocation without revoking", async () => {
    await goToCerts(certs);
    await userEvent.click(
      await screen.findByRole("button", { name: "Revoke CN=Root CA" })
    );
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
    expect(apiMock.post).not.toHaveBeenCalled();
  });
});

describe("OrganizationDetailPage — tenant dialog dismissal", () => {
  it("closes the edit-tenant dialog without saving", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Edit Prod" }));
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
    expect(apiMock.put).not.toHaveBeenCalled();
  });

  it("closes the delete-tenant confirmation without deleting", async () => {
    routeGet({ [URLS.org]: org, [URLS.tenants]: tenants });
    renderDetail();
    await userEvent.click(await screen.findByRole("button", { name: "Delete Prod" }));
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Cancel" })
    );
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    );
    expect(apiMock.delete).not.toHaveBeenCalled();
  });
});

describe("OrganizationDetailPage — what the token, sign-in and notification settings do", () => {
  it("describes each of the six fields with the text and keeps it editable", async () => {
    routeGet({
      [URLS.org]: org,
      [URLS.tenants]: tenants,
      [URLS.settings]: settings,
    });
    renderDetail();
    await screen.findByText("Widgets Inc");
    await userEvent.click(screen.getByRole("tab", { name: "Settings" }));
    await screen.findByLabelText("Access token lifetime (seconds)");
    const fields: [string, string][] = [
      ["MFA challenge lifetime (seconds)", SETTING_EFFECT.mfaChallengeLifetime],
      ["Access token lifetime (seconds)", SETTING_EFFECT.accessTokenLifetime],
      ["Refresh token lifetime (seconds)", SETTING_EFFECT.refreshTokenLifetime],
      ["Require email verification", SETTING_EFFECT.emailVerificationRequired],
      ["Verification grace period (hours)", SETTING_EFFECT.emailVerificationGracePeriod],
      ["Enable admin notifications", SETTING_EFFECT.adminNotifications],
    ];
    for (const [label, text] of fields) {
      const field = screen.getByLabelText(label);
      expect(field).toHaveAccessibleDescription(text);
      expect(field).toBeEnabled();
    }
  });
});
