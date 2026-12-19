import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { LinkedProvidersSection } from "./LinkedProvidersSection";
import { renderWithProviders } from "@/test/renderWithProviders";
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

  it("explains a refused unlink of the last way in", async () => {
    apiMock.delete.mockRejectedValue({ isAxiosError: true, response: { status: 409, data: {} } });
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
    await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/only way to sign in/);
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/me/federation-links/l1");
  });
});
