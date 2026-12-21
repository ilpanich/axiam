import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { LinkedProvidersSection } from "./LinkedProvidersSection";
import { makeClient, renderWithProviders } from "@/test/renderWithProviders";
import { peekInvitation, rememberInvitation, takePendingLink } from "@/services/federationLinks";

const OKTA = "11111111-2222-4333-8444-555555555555";
const GITHUB = "66666666-2222-4333-8444-555555555555";
const TOKEN = "c".repeat(64);

const listing = {
  links: [
    {
      id: "l1",
      federation_config_id: GITHUB,
      provider_name: "GitHub",
      provider_kind: "github",
      external_email: "ada@example.com",
      created_at: "2026-12-01T00:00:00Z",
    },
  ],
  providers: [
    {
      id: OKTA,
      provider_name: "Okta",
      provider_kind: "generic",
      protocol: "OidcConnect",
      linkable_in_browser: true,
      linkable_with_native_token: false,
    },
    {
      id: GITHUB,
      provider_name: "GitHub",
      provider_kind: "github",
      protocol: "OAuth2",
      linkable_in_browser: true,
      linkable_with_native_token: false,
    },
  ],
};

const assign = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  apiMock.get.mockResolvedValue(res(listing));
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, origin: "https://spa.example", assign },
  });
});

describe("LinkedProvidersSection", () => {
  it("lists linked providers and offers only the unlinked ones", async () => {
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByText("ada@example.com", { exact: false })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Link Okta" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Link GitHub" })).toBeNull();
  });

  it("asks for the current password, then starts the link and leaves for the provider", async () => {
    apiMock.post.mockResolvedValue(
      res({ authorize_url: "https://idp.example/auth", state: "st", expires_in_secs: 600 }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.type(screen.getByLabelText("Current password"), "pw-123");
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/me/federation-links/start", {
        federation_config_id: OKTA,
        redirect_uri: "https://spa.example/auth/sso/callback",
        current_password: "pw-123",
      }),
    );
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/auth"));
    expect(takePendingLink("st")).toEqual({ state: "st", providerName: "Okta" });
  });

  it("sends an administrator's invitation with the start request and then forgets it", async () => {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    apiMock.post.mockResolvedValue(
      res({ authorize_url: "https://idp.example/auth", state: "st", expires_in_secs: 600 }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByText(/invited you to link Okta/)).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole("button", { name: "Link Okta" })[0]);
    await userEvent.type(screen.getByLabelText("Current password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/users/me/federation-links/start",
        expect.objectContaining({ invitation_token: TOKEN }),
      ),
    );
    await vi.waitFor(() => expect(peekInvitation()).toBeNull());
  });

  // U-bundle review L3: an unlink needs the current password, like a link.
  it("asks for the current password before unlinking and sends it", async () => {
    apiMock.delete.mockResolvedValue(res(undefined));
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
    expect(screen.getByRole("button", { name: "Remove" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Current password to unlink"), "pw-9");
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    await vi.waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/me/federation-links/l1", {
        data: { current_password: "pw-9" },
      }),
    );
  });

  it("explains a refused unlink of the last way in", async () => {
    apiMock.delete.mockRejectedValue({ isAxiosError: true, response: { status: 409, data: {} } });
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
    await userEvent.type(screen.getByLabelText("Current password to unlink"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/only way to sign in/);
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/me/federation-links/l1", {
      data: { current_password: "pw" },
    });
  });

  // U-bundle review M2: the success line names the provider account.
  it("names the provider account that was linked", async () => {
    render(
      <QueryClientProvider client={makeClient()}>
        <MemoryRouter
          initialEntries={[
            {
              pathname: "/profile",
              state: { linkedProvider: "Okta", linkedAccount: "ada@okta.example" },
            },
          ]}
        >
          <LinkedProvidersSection />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Okta account ada@okta.example is now linked to your account.",
    );
  });

  async function startLink(password: string) {
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.type(screen.getByLabelText("Current password"), password);
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
  }

  it("says the password was not accepted when starting a link returns 401", async () => {
    apiMock.post.mockRejectedValue({ isAxiosError: true, response: { status: 401, data: {} } });
    renderWithProviders(<LinkedProvidersSection />);
    await startLink(`pw-${crypto.randomUUID()}`);
    expect(await screen.findByText("Your current password was not accepted.")).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });

  it("shows the server's sentence for any other start failure", async () => {
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 503, data: { error: "unavailable", message: "Provider is down" } },
    });
    renderWithProviders(<LinkedProvidersSection />);
    await startLink(`pw-${crypto.randomUUID()}`);
    expect(await screen.findByText(/Provider is down/)).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });

  it("drops an invitation the server refuses with 400, so the next attempt is self-service", async () => {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 400, data: { error: "bad_request", message: "Invitation expired" } },
    });
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click((await screen.findAllByRole("button", { name: "Link Okta" }))[0]);
    await userEvent.type(screen.getByLabelText("Current password"), `pw-${crypto.randomUUID()}`);
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
    expect(await screen.findByText(/Invitation expired/)).toBeInTheDocument();
    expect(peekInvitation()).toBeNull();
  });

  it("abandons a link or an unlink on Cancel without calling the server", async () => {
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Current password")).toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Unlink GitHub" }));
    await userEvent.type(screen.getByLabelText("Current password to unlink"), `pw-${crypto.randomUUID()}`);
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Current password to unlink")).toBeNull();
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });
});
