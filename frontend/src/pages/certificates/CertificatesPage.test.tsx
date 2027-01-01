import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, within, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { CertificatesPage } from "./CertificatesPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore } from "@/stores/auth";
import { setToastDispatch } from "@/hooks/useToast";

const soon = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000).toISOString();
const far = new Date(Date.now() + 400 * 24 * 60 * 60 * 1000).toISOString();

const certs = [
  {
    id: "c1",
    tenant_id: "t1",
    issuer_ca_id: "ca1",
    subject: "CN=device-001",
    public_cert_pem: "PEM",
    fingerprint: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55",
    cert_type: "Device",
    key_algorithm: "Rsa4096",
    not_before: "2026-01-01T00:00:00Z",
    not_after: soon,
    status: "Active",
    metadata: null,
    created_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "c2",
    tenant_id: "t1",
    issuer_ca_id: "ca1",
    subject: "CN=user-1",
    public_cert_pem: "PEM",
    fingerprint: "short",
    cert_type: "User",
    key_algorithm: "Ed25519",
    not_before: "2026-01-01T00:00:00Z",
    not_after: far,
    status: "Revoked",
    metadata: null,
    created_at: "2026-01-02T00:00:00Z",
  },
  {
    id: "c3",
    tenant_id: "t1",
    issuer_ca_id: "ca1",
    subject: "CN=svc-1",
    public_cert_pem: "PEM",
    fingerprint: "expired-fp",
    cert_type: "Service",
    key_algorithm: "Rsa4096",
    not_before: "2020-01-01T00:00:00Z",
    not_after: "2021-01-01T00:00:00Z",
    status: "Expired",
    metadata: null,
    created_at: "2020-01-01T00:00:00Z",
  },
];

const orgs = [{ id: "org1", name: "Acme", slug: "acme", created_at: "2026-01-01T00:00:00Z" }];

const activeCa = {
  id: "ca1",
  organization_id: "org1",
  subject: "CN=Acme Root CA",
  fingerprint: "ca-fp",
  key_algorithm: "Rsa4096",
  not_after: "2030-01-01T00:00:00Z",
  status: "Active",
  created_at: "2026-01-01T00:00:00Z",
};

const revokedCa = { ...activeCa, id: "ca2", status: "Revoked" };

function mockGetRoutes({
  certificates = certs,
  organizations = orgs,
  caCertificates = [activeCa],
}: {
  certificates?: unknown[];
  organizations?: unknown[];
  caCertificates?: unknown[];
} = {}) {
  apiMock.get.mockImplementation((url: string) => {
    if (url.includes("ca-certificates")) return Promise.resolve(res(caCertificates));
    if (url.includes("/organizations")) return Promise.resolve(res(organizations));
    if (url.includes("/certificates")) return Promise.resolve(res(certificates));
    return Promise.resolve(res([]));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: {
      id: "u1",
      username: "admin",
      email: "a@x.io",
      permissions: ["*"],
      tenant_id: "t1",
      principal_tenant_id: "t1",
      // The page addresses the organization's CA endpoint by id, taken straight
      // from `/auth/me`. It used to resolve the id by listing every
      // organization, which only a `super-admin` may do — so a tenant
      // administrator saw no CAs and no way to reach the page that creates one.
      org_id: "org1",
    },
    tenantSlug: "acme-tenant",
    orgSlug: "acme",
    isAuthenticated: true,
    isInitializing: false,
  });
});

afterEach(() => {
  setToastDispatch(null);
});

describe("CertificatesPage", () => {
  it("renders fetched certificates with status, expiry highlighting, and truncated fingerprint", async () => {
    mockGetRoutes();
    renderWithProviders(<CertificatesPage />);
    expect(await screen.findByText("CN=device-001")).toBeInTheDocument();
    expect(screen.getByText("CN=user-1")).toBeInTheDocument();
    expect(screen.getByText("CN=svc-1")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("Revoked")).toBeInTheDocument();
    expect(screen.getByText("Inactive")).toBeInTheDocument(); // Expired badge
    // A fingerprint longer than 17 chars is truncated to the first 17 plus an
    // ellipsis, with the full value preserved in the title attribute.
    const fpCell = screen.getByTitle("AA:BB:CC:DD:EE:FF:00:11:22:33:44:55");
    expect(fpCell).toHaveTextContent("AA:BB:CC:DD:EE:FF…");
    expect(screen.getByText("short")).toBeInTheDocument();
  });

  it("hands over the public certificate for any row, whatever its status", async () => {
    // The private key is shown once and never again — that is deliberate. The
    // public certificate is not a secret and is exactly what has to be
    // distributed, and a revoked or expired one is still the certificate a
    // relying party is asking about.
    const user = userEvent.setup();
    mockGetRoutes();
    renderWithProviders(<CertificatesPage />);
    await screen.findByText("CN=device-001");

    await user.click(
      screen.getByRole("button", { name: "View certificate for CN=user-1" })
    );

    const dialog = await screen.findByRole("dialog");
    // Twice over: once under the dialog heading and once in the summary grid.
    expect(within(dialog).getAllByText("CN=user-1").length).toBeGreaterThan(0);
    expect(within(dialog).getByText("Fingerprint")).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", { name: /Certificate \(\.crt\)/ })
    ).toBeInTheDocument();
  });

  it("disables the revoke action for non-active certificates", async () => {
    mockGetRoutes();
    renderWithProviders(<CertificatesPage />);
    await screen.findByText("CN=user-1");
    expect(
      screen.getByRole("button", { name: "Revoke certificate for CN=user-1" })
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Revoke certificate for CN=device-001" })
    ).toBeEnabled();
  });

  it("shows the empty state when there are no certificates", async () => {
    mockGetRoutes({ certificates: [] });
    renderWithProviders(<CertificatesPage />);
    expect(await screen.findByText("No certificates found.")).toBeInTheDocument();
  });

  it("shows a 'no active CA' message and blocks generation when no CA is available", async () => {
    mockGetRoutes({ caCertificates: [revokedCa] });
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    expect(
      within(dialog).getByText("No active CA available")
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(/This organization has no active CA/)
    ).toBeInTheDocument();
    // Not a dead end: the note links to the only page that issues one.
    expect(
      within(dialog).getByRole("link", { name: /CA Certificates/ })
    ).toHaveAttribute("href", "/organizations/org1");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=x");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    expect(
      await screen.findByText("An active CA certificate is required.")
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("shows a loading indicator for CA options while orgs are still resolving", async () => {
    let resolveOrgs!: (v: unknown) => void;
    const pendingOrgs = new Promise((resolve) => {
      resolveOrgs = resolve;
    });
    apiMock.get.mockImplementation((url: string) => {
      if (url.includes("/organizations")) return pendingOrgs;
      if (url.includes("/certificates")) return Promise.resolve(res(certs));
      return Promise.resolve(res([]));
    });
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Loading CAs…")).toBeInTheDocument();
    resolveOrgs(res(orgs));
    await waitFor(() => expect(apiMock.get).toHaveBeenCalled());
  });

  it("validates that a non-blank subject is required before generating", async () => {
    mockGetRoutes();
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "   ");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    expect(await screen.findByText("Subject is required.")).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("generates a certificate and reveals the private key once", async () => {
    mockGetRoutes();
    apiMock.post.mockResolvedValue(
      res({
        ...certs[0],
        id: "c99",
        subject: "CN=device-002",
        private_key_pem: "-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----",
      })
    );
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=device-002");
    await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Service");
    expect(within(dialog).queryByRole("note")).toBeNull();
    await userEvent.selectOptions(within(dialog).getByLabelText("Key Algorithm"), "Ed25519");
    expect(within(dialog).getByRole("note")).toHaveTextContent("2027-12-31");
    const validityInput = within(dialog).getByLabelText("Validity Days");
    await userEvent.clear(validityInput);
    await userEvent.type(validityInput, "90");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/certificates", {
        issuer_ca_id: "ca1",
        subject: "CN=device-002",
        cert_type: "Service",
        key_algorithm: "Ed25519",
        validity_days: 90,
      })
    );

    expect(await screen.findByText("Certificate Generated")).toBeInTheDocument();
    // The PEM renders in a <pre> preserving newlines. getByText's default
    // normalizer collapses the node's newlines to spaces but leaves the raw
    // matcher string untouched, so match on the exact rendered node text.
    const pemValue = "-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----";
    expect(
      screen.getByText(
        (_, node) => node?.tagName === "PRE" && node.textContent === pemValue
      )
    ).toBeInTheDocument();
    await userEvent.click(
      screen.getByRole("button", { name: "I've saved this information" })
    );
    expect(screen.queryByText("Certificate Generated")).not.toBeInTheDocument();
  });

  it("surfaces a generate error via inline message and toast", async () => {
    mockGetRoutes();
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.post.mockRejectedValue(new Error("CA is not active"));
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=fail");
    await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
    expect(await screen.findByText("CA is not active")).toBeInTheDocument();
    expect(toastSpy).toHaveBeenCalledWith({
      description: "CA is not active",
      variant: "destructive",
    });
  });

  it("revokes a certificate after confirmation", async () => {
    mockGetRoutes();
    apiMock.post.mockResolvedValue(res(undefined));
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Revoke certificate for CN=device-001" })
    );
    const dialog = screen.getByRole("dialog");
    expect(
      within(dialog).getByText(/Are you sure you want to revoke the certificate for "CN=device-001"/)
    ).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/certificates/c1/revoke")
    );
  });

  it("surfaces a revoke error via toast", async () => {
    mockGetRoutes();
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    apiMock.post.mockRejectedValue(new Error("Cannot revoke"));
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Revoke certificate for CN=device-001" })
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));
    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: "Cannot revoke",
        variant: "destructive",
      })
    );
  });

  it("closes the generate dialog via cancel and resets the form", async () => {
    mockGetRoutes();
    renderWithProviders(<CertificatesPage />);
    await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Subject *"), "CN=temp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  describe("Sign a CSR", () => {
    const csrPem =
      "-----BEGIN CERTIFICATE REQUEST-----\nreq\n-----END CERTIFICATE REQUEST-----";

    it("opens with the issuing CA, certificate type, validity and CSR fields — and no key algorithm", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      const dialog = await screen.findByRole("dialog", {
        name: /Sign a Certificate Signing Request/,
      });
      expect(within(dialog).getByLabelText("Issuing CA *")).toBeInTheDocument();
      expect(within(dialog).getByLabelText("Certificate Type")).toBeInTheDocument();
      expect(within(dialog).getByLabelText("Validity Days")).toBeInTheDocument();
      expect(
        within(dialog).getByLabelText(/Certificate signing request/)
      ).toBeInTheDocument();
      // The key is the caller's — nothing here lets an operator pick one.
      expect(
        within(dialog).queryByLabelText("Key Algorithm")
      ).not.toBeInTheDocument();
    });

    it("rejects a paste that is not a certificate signing request", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      const dialog = screen.getByRole("dialog");
      await userEvent.type(
        within(dialog).getByLabelText(/Certificate signing request/),
        "just some text"
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(
        /PEM-encoded certificate signing request/
      );
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("submits the same body whether the CSR was pasted or uploaded as a file", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(
        res({ ...certs[0], id: "c50", subject: "CN=csr-issued" })
      );
      renderWithProviders(<CertificatesPage />);

      // Paste.
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      let dialog = screen.getByRole("dialog");
      await userEvent.type(
        within(dialog).getByLabelText(/Certificate signing request/),
        csrPem
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      const pastedBody = apiMock.post.mock.calls[0][1];

      // Success opened the certificate view dialog — close it before
      // reopening Sign a CSR, so only one dialog is on screen at a time.
      await userEvent.click(
        await screen.findByRole("button", { name: "Close" })
      );
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

      // Upload — the file's contents fill the same textarea, so what is
      // submitted is exactly what was shown.
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      dialog = screen.getByRole("dialog");
      const file = new File([csrPem], "request.csr", {
        type: "application/pkcs10",
      });
      await userEvent.upload(
        within(dialog).getByLabelText("Upload certificate signing request file"),
        file
      );
      expect(
        await within(dialog).findByLabelText(/Certificate signing request/)
      ).toHaveValue(csrPem);
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(2));
      const uploadedBody = apiMock.post.mock.calls[1][1];

      expect(uploadedBody).toEqual(pastedBody);
      expect(pastedBody).toEqual({
        issuer_ca_id: "ca1",
        csr_pem: csrPem,
        cert_type: "User",
        validity_days: 365,
      });
      expect(apiMock.post.mock.calls[0][0]).toBe("/api/v1/certificates/sign-csr");
    });

    it("shows the server's 400 verbatim", async () => {
      mockGetRoutes();
      apiMock.post.mockRejectedValue(
        new Error(
          "AXIAM signs Ed25519 and RSA-4096 keys; this request carries Rsa2048"
        )
      );
      renderWithProviders(<CertificatesPage />);
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      const dialog = screen.getByRole("dialog");
      await userEvent.type(
        within(dialog).getByLabelText(/Certificate signing request/),
        csrPem
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      expect(
        await screen.findByText(
          "AXIAM signs Ed25519 and RSA-4096 keys; this request carries Rsa2048"
        )
      ).toBeInTheDocument();
    });

    it("goes straight to the certificate view on success, never the private-key reveal", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(
        res({ ...certs[0], id: "c60", subject: "CN=csr-issued" })
      );
      renderWithProviders(<CertificatesPage />);
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      const dialog = screen.getByRole("dialog");
      await userEvent.type(
        within(dialog).getByLabelText(/Certificate signing request/),
        csrPem
      );
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));

      const viewDialog = await screen.findByRole("dialog");
      expect(within(viewDialog).getAllByText("CN=csr-issued").length).toBeGreaterThan(0);
      expect(
        within(viewDialog).getByRole("button", { name: /Certificate \(\.crt\)/ })
      ).toBeInTheDocument();
      // There is no key to reveal — this endpoint never generated one — so the
      // secret modal must never have been reachable on this path.
      expect(screen.queryByText("Certificate Generated")).not.toBeInTheDocument();
      expect(
        screen.queryByText("I've saved this information")
      ).not.toBeInTheDocument();
    });
  });
  // ─── S-7b — Server certificates ─────────────────────────────────────────────

  describe("Server certificates (S-7b)", () => {
    const csrPem =
      "-----BEGIN CERTIFICATE REQUEST-----\nreq\n-----END CERTIFICATE REQUEST-----";

    async function openGenerate() {
      await userEvent.click(await screen.findByRole("button", { name: /Generate Certificate/ }));
      return screen.getByRole("dialog");
    }

    async function openCsr() {
      await userEvent.click(await screen.findByRole("button", { name: /Sign a CSR/ }));
      return screen.getByRole("dialog");
    }

    it("offers Server in both dialogs, with the SAN list shown only for Server", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);

      for (const open of [openGenerate, openCsr]) {
        const dialog = await open();
        const type = within(dialog).getByLabelText("Certificate Type");
        expect(within(type).getByRole("option", { name: /Server/ })).toBeInTheDocument();
        // I4: every client type opens and stays exactly as before — no names.
        for (const t of ["User", "Service", "Device"]) {
          await userEvent.selectOptions(type, t);
          expect(
            within(dialog).queryByRole("group", { name: /Subject alternative names/ })
          ).not.toBeInTheDocument();
        }
        await userEvent.selectOptions(type, "Server");
        const sans = within(dialog).getByRole("group", { name: /Subject alternative names/ });
        // One empty DNS row to start with, and the three rules the fence rests on.
        expect(within(sans).getByLabelText("Name 1 kind")).toHaveValue("dns");
        expect(within(sans).getByLabelText("Name 1")).toHaveValue("");
        expect(sans).toHaveTextContent(/server_cert_allowed_names/);
        expect(sans).toHaveTextContent(/empty list refuses every Server certificate/);
        await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      }
    });

    it("generates a Server certificate with one row per name, DNS and IP, in order", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(
        res({ ...certs[0], id: "s1", cert_type: "Server", subject: "api.lakeside.internal", private_key_pem: "PK" })
      );
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "api.lakeside.internal");
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.type(within(dialog).getByLabelText("Name 1"), " api.lakeside.internal ");
      await userEvent.click(within(dialog).getByRole("button", { name: "Add name" }));
      await userEvent.selectOptions(within(dialog).getByLabelText("Name 2 kind"), "ip");
      await userEvent.type(within(dialog).getByLabelText("Name 2"), "10.0.0.5");
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));

      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      expect(apiMock.post.mock.calls[0][0]).toBe("/api/v1/certificates");
      expect(apiMock.post.mock.calls[0][1]).toEqual({
        issuer_ca_id: "ca1",
        subject: "api.lakeside.internal",
        cert_type: "Server",
        key_algorithm: "Rsa4096",
        validity_days: 365,
        subject_alt_names: [{ dns: "api.lakeside.internal" }, { ip: "10.0.0.5" }],
      });
    });

    it("refuses a Server request with a blank name before sending anything", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "api.lakeside.internal");
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(
        /Subject alternative name 1 is empty/
      );
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("refuses a Server request whose every name was removed", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "api.lakeside.internal");
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.click(within(dialog).getByRole("button", { name: "Remove name 1" }));
      expect(within(dialog).queryByLabelText("Name 1")).not.toBeInTheDocument();
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(
        /at least one subject alternative name/
      );
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("sends a name the fence will refuse as typed, and shows the server's 400 verbatim", async () => {
      // No client-side matcher: an off-list name, a U-label, a trailing dot, a
      // partial wildcard and an IPv4-mapped address all reach the server, whose
      // message names the remedy.
      mockGetRoutes();
      // The shape of the server's own text (`server_names.rs`).
      const message =
        'subject_alt_names: "bücher.lakeside.internal" is not ASCII; write internationalised labels in their A-label (punycode, xn--…) form';
      apiMock.post.mockRejectedValue(new Error(message));
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "api.lakeside.internal");
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.type(within(dialog).getByLabelText("Name 1"), "bücher.lakeside.internal");
      await userEvent.click(within(dialog).getByRole("button", { name: "Add name" }));
      await userEvent.type(within(dialog).getByLabelText("Name 2"), "api.lakeside.internal.");
      await userEvent.click(within(dialog).getByRole("button", { name: "Add name" }));
      await userEvent.selectOptions(within(dialog).getByLabelText("Name 3 kind"), "ip");
      await userEvent.type(within(dialog).getByLabelText("Name 3"), "::ffff:10.0.0.5");
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));

      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      expect(apiMock.post.mock.calls[0][1].subject_alt_names).toEqual([
        { dns: "bücher.lakeside.internal" },
        { dns: "api.lakeside.internal." },
        { ip: "::ffff:10.0.0.5" },
      ]);
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(message);
    });

    it("I4 twin: a type switched away from Server sends no names", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(res({ ...certs[0], id: "d9", private_key_pem: "PK" }));
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "device-009");
      const type = within(dialog).getByLabelText("Certificate Type");
      await userEvent.selectOptions(type, "Server");
      await userEvent.type(within(dialog).getByLabelText("Name 1"), "api.lakeside.internal");
      await userEvent.selectOptions(type, "Device");
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      const body = apiMock.post.mock.calls[0][1];
      expect(body.cert_type).toBe("Device");
      expect(body).not.toHaveProperty("subject_alt_names");
    });

    it("I4 twin: a User request's body is exactly today's", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(res({ ...certs[1], id: "u9", private_key_pem: "PK" }));
      renderWithProviders(<CertificatesPage />);
      const dialog = await openGenerate();
      await userEvent.type(within(dialog).getByLabelText("Subject *"), "user-9");
      await userEvent.click(within(dialog).getByRole("button", { name: "Generate" }));
      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      expect(Object.keys(apiMock.post.mock.calls[0][1]).sort()).toEqual([
        "cert_type",
        "issuer_ca_id",
        "key_algorithm",
        "subject",
        "validity_days",
      ]);
    });

    it("signs a CSR as a Server certificate with its names stated beside the CSR", async () => {
      mockGetRoutes();
      apiMock.post.mockResolvedValue(res({ ...certs[0], id: "s2", cert_type: "Server" }));
      renderWithProviders(<CertificatesPage />);
      const dialog = await openCsr();
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      expect(
        within(dialog).getByRole("group", { name: /Subject alternative names/ })
      ).toHaveTextContent(/Vault holds/);
      await userEvent.type(within(dialog).getByLabelText("Name 1"), "api.lakeside.internal");
      await userEvent.type(within(dialog).getByLabelText(/Certificate signing request/), csrPem);
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      await waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
      expect(apiMock.post.mock.calls[0][0]).toBe("/api/v1/certificates/sign-csr");
      expect(apiMock.post.mock.calls[0][1]).toEqual({
        issuer_ca_id: "ca1",
        csr_pem: csrPem,
        cert_type: "Server",
        validity_days: 365,
        subject_alt_names: [{ dns: "api.lakeside.internal" }],
      });
    });

    it("shows the Vault custodian's refusal of a Server CSR as it comes", async () => {
      mockGetRoutes();
      // The server's own text (`CertService::sign_csr`, axiam-pki).
      const message =
        "a Server certificate cannot be issued from a caller's CSR under a CA whose key is held by a remote signer: the signer copies the CSR's subjectAltName verbatim and ignores any other, and AXIAM refuses a CSR that carries one. Issue it with POST /api/v1/certificates under this CA, or sign the CSR under a CA whose key AXIAM holds";
      apiMock.post.mockRejectedValue(new Error(message));
      renderWithProviders(<CertificatesPage />);
      const dialog = await openCsr();
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.type(within(dialog).getByLabelText("Name 1"), "api.lakeside.internal");
      await userEvent.type(within(dialog).getByLabelText(/Certificate signing request/), csrPem);
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(message);
    });

    it("refuses a Server CSR with a blank name before sending anything", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      const dialog = await openCsr();
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.type(within(dialog).getByLabelText(/Certificate signing request/), csrPem);
      await userEvent.click(within(dialog).getByRole("button", { name: "Sign" }));
      expect(await within(dialog).findByRole("alert")).toHaveTextContent(
        /Subject alternative name 1 is empty/
      );
      expect(apiMock.post).not.toHaveBeenCalled();
    });

    it("starts every reopened dialog on one empty name", async () => {
      mockGetRoutes();
      renderWithProviders(<CertificatesPage />);
      let dialog = await openGenerate();
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      await userEvent.type(within(dialog).getByLabelText("Name 1"), "stale.lakeside.internal");
      await userEvent.click(within(dialog).getByRole("button", { name: "Add name" }));
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      dialog = await openGenerate();
      await userEvent.selectOptions(within(dialog).getByLabelText("Certificate Type"), "Server");
      expect(within(dialog).getByLabelText("Name 1")).toHaveValue("");
      expect(within(dialog).queryByLabelText("Name 2")).not.toBeInTheDocument();
    });
  });
});
