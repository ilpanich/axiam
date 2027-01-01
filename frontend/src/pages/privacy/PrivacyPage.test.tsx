import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { PrivacyPage } from "./PrivacyPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore } from "@/stores/auth";
import { setToastDispatch } from "@/hooks/useToast";

function setUser(permissions: string[]) {
  useAuthStore.setState({
    user: { id: "u1", username: "admin", email: "a@x.io", permissions, tenant_id: "t1" },
    tenantSlug: "acme-tenant",
    orgSlug: "acme",
    isAuthenticated: true,
    isInitializing: false,
  });
}

const toastSpy = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  setUser([]);
  setToastDispatch(toastSpy);
});

afterEach(() => {
  setToastDispatch(null);
});

describe("PrivacyPage", () => {
  it("renders the five self-service sections", () => {
    renderWithProviders(<PrivacyPage />);
    expect(screen.getByText("Applications you allowed")).toBeInTheDocument();
    expect(screen.getByText("Export your data")).toBeInTheDocument();
    expect(screen.getByText("Redeem a download link")).toBeInTheDocument();
    expect(screen.getByText("Delete your account")).toBeInTheDocument();
    expect(screen.getByText("Cancel a pending deletion")).toBeInTheDocument();
  });

  it("hides the 'act on behalf of' fields without gdpr:export / users:erase", () => {
    renderWithProviders(<PrivacyPage />);
    expect(screen.queryByLabelText(/Act on behalf of/)).not.toBeInTheDocument();
  });

  it("shows the export 'act on behalf of' field with gdpr:export", () => {
    setUser(["gdpr:export"]);
    renderWithProviders(<PrivacyPage />);
    expect(screen.getAllByLabelText(/Act on behalf of/).length).toBe(1);
  });

  it("requests a self-service export", async () => {
    apiMock.post.mockResolvedValue(res({ queued: true }));
    renderWithProviders(<PrivacyPage />);
    await userEvent.click(screen.getByRole("button", { name: "Request Export" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/account/export", {
        user_id: undefined,
      })
    );
    expect(toastSpy).toHaveBeenCalledWith(
      expect.objectContaining({ description: expect.stringContaining("Export requested") })
    );
  });

  it("redeems a download token and triggers a download", async () => {
    apiMock.get.mockResolvedValue(res({ some: "export-data" }));
    // jsdom doesn't implement anchor click download side effects meaningfully,
    // but createObjectURL must exist for the save helper to run without throwing.
    URL.createObjectURL = vi.fn(() => "blob:mock");
    URL.revokeObjectURL = vi.fn();
    renderWithProviders(<PrivacyPage />);
    await userEvent.type(screen.getByLabelText("Download token"), "tok-123");
    await userEvent.click(screen.getByRole("button", { name: "Download" }));
    await waitFor(() =>
      expect(apiMock.get).toHaveBeenCalledWith("/api/v1/account/export/tok-123")
    );
  });

  it("shows an error inline when the download token is rejected", async () => {
    apiMock.get.mockRejectedValue(new Error("Token not found"));
    renderWithProviders(<PrivacyPage />);
    await userEvent.type(screen.getByLabelText("Download token"), "bad-token");
    await userEvent.click(screen.getByRole("button", { name: "Download" }));
    expect(await screen.findByText("Token not found")).toBeInTheDocument();
  });

  it("requests erasure after confirmation", async () => {
    apiMock.post.mockResolvedValue(res({ scheduled: true }));
    renderWithProviders(<PrivacyPage />);
    await userEvent.click(screen.getByRole("button", { name: "Request Erasure" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Request Erasure" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/account/delete", {
        user_id: undefined,
      })
    );
  });

  it("cancels a pending deletion", async () => {
    apiMock.get.mockResolvedValue(res({ cancelled: true }));
    renderWithProviders(<PrivacyPage />);
    await userEvent.type(screen.getByLabelText("Cancellation token"), "cancel-tok");
    await userEvent.click(screen.getByRole("button", { name: "Cancel Deletion" }));
    await waitFor(() =>
      expect(apiMock.get).toHaveBeenCalledWith("/api/v1/auth/account/delete/cancel", {
        params: { token: "cancel-tok" },
      })
    );
  });

  it("quotes the tenant's own grace window in the erasure toast", async () => {
    // The prose on the page has read the effective
    // `privacy.deletion_grace_period_days` for a while; the toast still said
    // "30 days" regardless, so an operator on a tenant with a 7-day window was
    // told two different numbers on the same screen by the same action.
    apiMock.get.mockResolvedValue(
      res({ privacy: { deletion_grace_period_days: 7 } })
    );
    apiMock.post.mockResolvedValue(res({ scheduled: true }));
    renderWithProviders(<PrivacyPage />);
    await screen.findAllByText(/7 days/);

    await userEvent.click(screen.getByRole("button", { name: "Request Erasure" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(
      within(dialog).getByRole("button", { name: "Request Erasure" })
    );

    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          description: expect.stringContaining("7 days"),
        })
      )
    );
  });

  it("refreshes the user views after scheduling an erasure", async () => {
    // The account is disabled and marked deletion-pending immediately. With a
    // 60s stale time and no invalidation, the Users list went on reporting it
    // Active — which reads as the erasure having silently failed.
    apiMock.post.mockResolvedValue(res({ scheduled: true }));
    const { client } = renderWithProviders(<PrivacyPage />);
    const invalidate = vi.spyOn(client, "invalidateQueries");

    await userEvent.click(screen.getByRole("button", { name: "Request Erasure" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(
      within(dialog).getByRole("button", { name: "Request Erasure" })
    );

    await waitFor(() =>
      expect(invalidate).toHaveBeenCalledWith({ queryKey: ["users"] })
    );
  });

  it("refreshes the user views after cancelling a deletion", async () => {
    apiMock.get.mockResolvedValue(res({ cancelled: true }));
    const { client } = renderWithProviders(<PrivacyPage />);
    const invalidate = vi.spyOn(client, "invalidateQueries");

    await userEvent.type(screen.getByLabelText("Cancellation token"), "cancel-tok");
    await userEvent.click(screen.getByRole("button", { name: "Cancel Deletion" }));

    await waitFor(() =>
      expect(invalidate).toHaveBeenCalledWith({ queryKey: ["users"] })
    );
  });

  // ─── Consents (TA-19) ──────────────────────────────────────────────────────

  const TYPE = "oidc_scope_release:";

  /** Two records of one self-registered client, one of an administrator's. */
  function serveConsents() {
    const record = (consent_type: string, version: string, withdrawable = true) => ({
      consent_type,
      version,
      withdrawable,
      accepted_at: "2026-11-02T10:00:00Z",
    });
    const state = {
      records: [
        record("terms_of_service", "1.0", false),
        record(`${TYPE}https://agent.example/id`, "client:openid"),
        record(`${TYPE}https://agent.example/id`, "client:openid profile"),
        record(`${TYPE}shop`, "address"),
      ],
    };
    apiMock.get.mockImplementation((url: string, config?: unknown) => {
      if (url === "/api/v1/account/consents") return Promise.resolve(res(state.records));
      if (url === "/api/v1/account/consents/oidc-client") {
        const id = (config as { params: { client_id: string } }).params.client_id;
        return id === "shop"
          ? Promise.reject(new Error("gone"))
          : Promise.resolve(
              res({ client_id: id, name: "Agent", redirect_origins: [], verified: false })
            );
      }
      return Promise.resolve(res({}));
    });
    return state;
  }

  const AGENT = { name: "Withdraw consent for Agent" };

  it("lists one entry per application and no registration consent", async () => {
    serveConsents();
    renderWithProviders(<PrivacyPage />);
    expect(await screen.findByRole("button", AGENT)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Withdraw consent for shop" })
    ).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /^Withdraw consent/ })).toHaveLength(2);
    expect(screen.getByText(/Allowed: openid, profile\./)).toBeInTheDocument();
    expect(screen.getByText(/Nobody has checked its name/)).toBeInTheDocument();
  });

  it("shows the target a consent was given for, apart from the scopes", async () => {
    const state = serveConsents();
    state.records.push({
      consent_type: `${TYPE}https://agent.example/id`,
      version: 'client:openid "https://mcp.example.com/mcp"',
      withdrawable: true,
      accepted_at: "2026-11-02T10:00:00Z",
    });
    renderWithProviders(<PrivacyPage />);
    expect(
      await screen.findByText(
        /Allowed: openid, profile\. For: https:\/\/mcp\.example\.com\/mcp\./
      )
    ).toBeInTheDocument();
  });

  it("withdraws a consent after confirmation", async () => {
    const state = serveConsents();
    apiMock.delete.mockImplementation(() => {
      state.records = state.records.filter((r) => !r.consent_type.includes("agent"));
      return Promise.resolve(res({ withdrawn: 2 }));
    });
    renderWithProviders(<PrivacyPage />);
    await userEvent.click(await screen.findByRole("button", AGENT));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("works until it expires");
    expect(apiMock.delete).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }));

    await waitFor(() =>
      expect(screen.queryByRole("button", AGENT)).not.toBeInTheDocument()
    );
    expect(apiMock.delete).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-scopes/https%3A%2F%2Fagent.example%2Fid"
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(toastSpy).toHaveBeenCalledWith(
      expect.objectContaining({ description: "Consent withdrawn." })
    );
  });

  it("keeps the dialog and the entry when a withdrawal fails", async () => {
    serveConsents();
    apiMock.delete.mockRejectedValueOnce(new Error("try again"));
    apiMock.delete.mockResolvedValueOnce(res({ withdrawn: 0 }));
    renderWithProviders(<PrivacyPage />);
    await userEvent.click(await screen.findByRole("button", AGENT));
    const dialog = screen.getByRole("dialog");
    const confirm = () =>
      userEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }));
    await confirm();
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("try again");
    expect(screen.getByRole("button", AGENT)).toBeInTheDocument();

    await confirm();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.delete).toHaveBeenCalledTimes(2);
  });

  it("says when the consents could not be loaded and loads them again", async () => {
    apiMock.get.mockRejectedValue(new Error("down"));
    renderWithProviders(<PrivacyPage />);
    const again = await screen.findByRole("button", { name: "Load consents again" });
    expect(screen.getByText("Your consents could not be loaded.")).toHaveAttribute(
      "role",
      "alert"
    );
    serveConsents();
    await userEvent.click(again);
    expect(await screen.findByRole("button", AGENT)).toBeInTheDocument();
  });
});
