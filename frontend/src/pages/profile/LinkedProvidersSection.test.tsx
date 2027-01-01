import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { LinkedProvidersSection } from "./LinkedProvidersSection";
import { useAuthStore, type AuthUser } from "@/stores/auth";
import { makeClient, renderWithProviders } from "@/test/renderWithProviders";
import {
  peekInvitation,
  rememberInvitation,
  rememberPendingStepUp,
  takePendingLink,
  takePendingStepUp,
} from "@/services/federationLinks";

const OKTA = "11111111-2222-4333-8444-555555555555";
const GITHUB = "66666666-2222-4333-8444-555555555555";
const TOKEN = "c".repeat(64);
const CODE = "Code from your authenticator app";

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

  // TA-30: an account with a second factor proves it as well.
  describe("with a second factor", () => {
    beforeEach(() => {
      useAuthStore.setState({ user: { id: "u1" } as AuthUser });
      apiMock.get.mockImplementation((url: string) =>
        Promise.resolve(
          res(url.endsWith("/mfa-methods") ? [{ method_id: "m1", method_type: "Totp" }] : listing),
        ),
      );
    });
    afterEach(() => useAuthStore.setState({ user: null }));

    it("sends a code with the link, and nothing without one", async () => {
      apiMock.post.mockResolvedValue(
        res({ authorize_url: "https://idp.example/auth", state: "st", expires_in_secs: 600 }),
      );
      renderWithProviders(<LinkedProvidersSection />);
      await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
      await screen.findByLabelText(CODE);
      await userEvent.type(screen.getByLabelText("Current password"), "pw");
      await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(/Enter a code/);
      expect(apiMock.post).not.toHaveBeenCalled();
      await userEvent.type(screen.getByLabelText(CODE), "111222");
      await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
      await vi.waitFor(() =>
        expect(apiMock.post).toHaveBeenCalledWith(
          "/api/v1/users/me/federation-links/start",
          expect.objectContaining({
            current_password: "pw",
            factor_proof: { totp_code: "111222" },
          }),
        ),
      );
    });

    it("sends a code with the unlink and words a refusal for both proofs", async () => {
      apiMock.delete.mockRejectedValue({ isAxiosError: true, response: { status: 401, data: {} } });
      renderWithProviders(<LinkedProvidersSection />);
      await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
      await userEvent.type(screen.getByLabelText("Current password to unlink"), "pw");
      await userEvent.type(await screen.findByLabelText(CODE), "111222");
      await userEvent.click(screen.getByRole("button", { name: "Remove" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(/or your second factor/);
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/me/federation-links/l1", {
        data: { current_password: "pw", factor_proof: { totp_code: "111222" } },
      });
    });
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

  // LINK-MANAGED: the organization's provider manages the account.
  const managedRefusal = {
    isAxiosError: true,
    response: { status: 403, data: { reason_code: "managed_by_provider", message: "server text" } },
  };
  const NOTICE =
    "Your organization manages your sign-in providers. An administrator can remove one, or invite you to link another.";

  it("shows the notice and no add or remove buttons for a managed account", async () => {
    apiMock.get.mockResolvedValue(
      res({ ...listing, managed: true, step_up: "unavailable", first_password: "reset_mail" }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByRole("status")).toHaveTextContent(NOTICE);
    expect(screen.getByText("ada@example.com", { exact: false })).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText(/Forgot password/)).toBeNull();
  });

  // An administrator's invitation is the one way a managed account adds a link.
  const GITLAB = "99999999-2222-4333-8444-555555555555";
  const invitedListing = {
    ...listing,
    managed: true,
    links: [{ ...listing.links[0], can_step_up: true }],
    providers: [...listing.providers, { ...listing.providers[0], id: GITLAB, provider_name: "GitLab" }],
  };
  const buttonNames = () => screen.queryAllByRole("button").map((b) => b.textContent);

  function invited(extra: Record<string, unknown> = {}) {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    apiMock.get.mockResolvedValue(res({ ...invitedListing, ...extra }));
  }

  it("lets a managed account use an invitation, and offers nothing else", async () => {
    invited();
    apiMock.post.mockResolvedValue(
      res({ authorize_url: "https://idp.example/auth", state: "st", expires_in_secs: 600 }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByText(/invited you to link Okta/)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(NOTICE);
    expect(buttonNames()).toEqual(["Link Okta"]);
    await userEvent.click(screen.getByRole("button", { name: "Link Okta" }));
    await userEvent.type(screen.getByLabelText("Current password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/me/federation-links/start", {
        federation_config_id: OKTA,
        redirect_uri: "https://spa.example/auth/sso/callback",
        current_password: "pw",
        invitation_token: TOKEN,
      }),
    );
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/auth"));
  });

  it("confirms an invited link at a linked provider for a managed account", async () => {
    invited({ step_up: "provider" });
    apiMock.post.mockResolvedValue(
      res({ authorize_url: "https://idp.example/x", state: "st", expires_in_secs: 600 }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    expect(buttonNames()).toEqual(["Confirm with GitHub", "Cancel"]);
    await userEvent.click(screen.getByRole("button", { name: "Confirm with GitHub" }));
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/x"));
    expect(takePendingStepUp("st")?.action).toEqual({ kind: "link", federationConfigId: OKTA });
    expect(peekInvitation()?.token).toBe(TOKEN);
  });

  it("reopens the invited confirmation on a retry", async () => {
    invited({ step_up: "provider" });
    renderAt({ retryStepUp: { kind: "link", federationConfigId: OKTA } });
    expect(
      await screen.findByRole("group", { name: "Confirm linking Okta" }),
    ).toBeInTheDocument();
  });

  it("says why an invitation cannot be used when nothing can confirm", async () => {
    invited({ step_up: "unavailable", first_password: "administrator" });
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByText(/Please ask your administrator/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText(/invited you/)).toBeNull();
  });

  it.each([
    [400, { message: "this invitation is not valid: it has expired" }, /invitation is not valid/],
    [403, { reason_code: "managed_by_provider", message: "server text" }, null],
  ])("leaves no dead form when the invited start answers %s", async (status, data, shown) => {
    invited();
    apiMock.post.mockRejectedValue({ isAxiosError: true, response: { status, data } });
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.type(screen.getByLabelText("Current password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
    if (shown) expect(await screen.findByRole("alert")).toHaveTextContent(shown);
    await vi.waitFor(() => expect(screen.queryByRole("button")).toBeNull());
    expect(screen.queryByLabelText("Current password")).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent(NOTICE);
    expect(screen.queryByText("server text")).toBeNull();
    expect(peekInvitation()).toBeNull();
  });

  it("drops an invitation that no longer opens the confirmation", async () => {
    invited({ step_up: "provider" });
    apiMock.post.mockRejectedValue(managedRefusal);
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm with GitHub" }));
    await vi.waitFor(() => expect(screen.queryByRole("button")).toBeNull());
    expect(screen.getByRole("status")).toHaveTextContent(NOTICE);
    expect(peekInvitation()).toBeNull();
  });

  it("shows no notice when the server says nothing about management", async () => {
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByRole("button", { name: "Link Okta" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Unlink GitHub" })).toBeInTheDocument();
    expect(screen.queryByText(NOTICE)).toBeNull();
  });

  it.each(["link", "unlink"])("explains a %s refused as managed and drops the buttons", async (what) => {
    apiMock.post.mockRejectedValue(managedRefusal);
    apiMock.delete.mockRejectedValue(managedRefusal);
    renderWithProviders(<LinkedProvidersSection />);
    if (what === "link") {
      await startLink("pw");
    } else {
      await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
      await userEvent.type(screen.getByLabelText("Current password to unlink"), "pw");
      await userEvent.click(screen.getByRole("button", { name: "Remove" }));
    }
    expect(await screen.findByRole("status")).toHaveTextContent(NOTICE);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByText("server text")).toBeNull();
  });

  it("explains a confirmation refused as managed", async () => {
    apiMock.get.mockResolvedValue(
      res({ ...listing, step_up: "provider", links: [{ ...listing.links[0], can_step_up: true }] }),
    );
    apiMock.post.mockRejectedValue(managedRefusal);
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm with GitHub" }));
    expect(await screen.findByRole("status")).toHaveTextContent(NOTICE);
    expect(screen.queryByRole("button")).toBeNull();
    expect(assign).not.toHaveBeenCalled();
  });
});

// ─── H-134: confirming a change without a password ────────────────────────────

const CANNOT =
  "None of the providers linked to this account can confirm that you signed in just now, so this change needs a password, and this account has none.";

function stepUpListing(
  step_up: string | undefined,
  extra: Record<string, unknown> = {},
) {
  return {
    ...listing,
    ...(step_up ? { step_up } : {}),
    links: [
      { ...listing.links[0], can_step_up: false },
      {
        ...listing.links[0],
        id: "l2",
        federation_config_id: "77777777-2222-4333-8444-555555555555",
        provider_name: "Entra",
        external_email: "ada@entra.example",
        can_step_up: true,
      },
    ],
    ...extra,
  };
}

function refusal(status: number, data: Record<string, unknown>) {
  return { isAxiosError: true, response: { status, data } };
}

const started = res({
  authorize_url: "https://idp.example/again",
  state: "step-state",
  expires_in_secs: 600,
});

function stored(): string {
  return Object.keys(sessionStorage)
    .map((k) => `${k}=${sessionStorage.getItem(k)}`)
    .join(";");
}

describe("LinkedProvidersSection — step_up", () => {
  it.each([undefined, "password"])(
    "asks for the password when step_up is %s",
    async (value) => {
      apiMock.get.mockResolvedValue(res(stepUpListing(value)));
      renderWithProviders(<LinkedProvidersSection />);
      await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
      expect(screen.getByLabelText("Current password")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /Confirm with/ })).toBeNull();
      await userEvent.click(screen.getByRole("button", { name: "Unlink Entra" }));
      expect(screen.getByLabelText("Current password to unlink")).toBeInTheDocument();
    },
  );

  it("starts a step-up for a link and stores only the kind of action and ids", async () => {
    apiMock.get.mockResolvedValue(res(stepUpListing("provider")));
    apiMock.post.mockResolvedValue(started);
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    expect(screen.queryByLabelText("Current password")).toBeNull();
    // Only a link that can prove a sign-in is offered.
    expect(screen.queryByRole("button", { name: "Confirm with GitHub" })).toBeNull();
    const confirm = screen.getByRole("button", { name: "Confirm with Entra" });
    expect(confirm).toHaveFocus();
    await userEvent.click(confirm);

    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/again"));
    expect(apiMock.post).toHaveBeenCalledExactlyOnceWith(
      "/api/v1/users/me/federation-links/step-up/start",
      { link_id: "l2", redirect_uri: "https://spa.example/auth/sso/callback" },
    );
    expect(stored()).toBe(
      `axiam.federationLink.stepUp={"state":"step-state","proofLinkId":"l2","action":{"kind":"link","federationConfigId":"${OKTA}"}}`,
    );
  });

  it("starts a step-up for an unlink, and Cancel closes the confirmation", async () => {
    apiMock.get.mockResolvedValue(res(stepUpListing("provider")));
    apiMock.post.mockResolvedValue(started);
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Unlink GitHub" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("button", { name: "Confirm with Entra" })).toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Unlink GitHub" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm with Entra" }));
    await vi.waitFor(() => expect(assign).toHaveBeenCalled());
    expect(apiMock.delete).not.toHaveBeenCalled();
    expect(takePendingStepUp("step-state")).toEqual({
      state: "step-state",
      proofLinkId: "l2",
      action: { kind: "unlink", linkId: "l1" },
    });
  });

  it.each([
    ["link", "Link Okta"],
    ["unlink", "Unlink GitHub"],
  ])("shows the server's sentence when a step-up for a %s is refused", async (_k, button) => {
    apiMock.get.mockResolvedValue(res(stepUpListing("provider")));
    apiMock.post.mockRejectedValue(
      refusal(403, {
        error: "step_up_unavailable",
        reason_code: "provider_cannot_prove_sign_in",
        message: "Entra cannot confirm that you signed in just now.",
      }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: button }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm with Entra" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Entra cannot confirm that you signed in just now.",
    );
    expect(assign).not.toHaveBeenCalled();
    expect(stored()).toBe("");
    // The listing is read again, as it may no longer say how to confirm.
    await vi.waitFor(() => expect(apiMock.get).toHaveBeenCalledTimes(2));
  });

  it("does not leave for the provider when nothing can be stored", async () => {
    apiMock.get.mockResolvedValue(res(stepUpListing("provider")));
    apiMock.post.mockResolvedValue(started);
    const setItem = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm with Entra" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/storage/);
    expect(assign).not.toHaveBeenCalled();
    setItem.mockRestore();
  });

  it("shows step_up_required when the listing was stale", async () => {
    apiMock.post.mockRejectedValue(
      refusal(403, {
        error: "step_up_required",
        message:
          "Sign in again at a provider that is already linked to this account to confirm this change.",
      }),
    );
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(await screen.findByRole("button", { name: "Link Okta" }));
    await userEvent.type(screen.getByLabelText("Current password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Continue to Okta" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Sign in again at a provider/);
  });

  it.each([
    [
      "reset_mail",
      "To set one, sign out and use 'Forgot password' on the sign-in page. We will send a mail to your address.",
    ],
    [
      "verify_email_first",
      "First verify your email address in your profile. Then sign out and use 'Forgot password' on the sign-in page.",
    ],
    [
      "administrator",
      "You cannot set one yourself while these providers are linked. Please ask your administrator.",
    ],
    [
      undefined,
      "You cannot set one yourself while these providers are linked. Please ask your administrator.",
    ],
  ])("says how to get a password for first_password %s", async (first_password, sentence) => {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    apiMock.get.mockResolvedValue(res(stepUpListing("unavailable", { first_password })));
    renderWithProviders(<LinkedProvidersSection />);
    expect(await screen.findByRole("status")).toHaveTextContent(`${CANNOT} ${sentence}`);
    // Nothing here could succeed, so nothing offers it.
    expect(screen.queryByRole("button", { name: /Link|Unlink|Confirm/ })).toBeNull();
    expect(screen.queryAllByRole("button", { name: "Resend verification email" })).toHaveLength(
      first_password === "verify_email_first" ? 1 : 0,
    );
  });

  it("resends the verification mail and says so", async () => {
    apiMock.get.mockResolvedValue(
      res(stepUpListing("unavailable", { first_password: "verify_email_first" })),
    );
    apiMock.post.mockResolvedValue(res(undefined));
    renderWithProviders(<LinkedProvidersSection />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Resend verification email" }),
    );
    expect(await screen.findByText(/Verification email sent/)).toBeInTheDocument();
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/users/me/resend-verification");
  });

  it("drops an abandoned step-up when the profile is shown again", async () => {
    rememberPendingStepUp({
      state: "old",
      proofLinkId: "l2",
      action: { kind: "unlink", linkId: "l1" },
    });
    renderWithProviders(<LinkedProvidersSection />);
    await screen.findByRole("button", { name: "Link Okta" });
    expect(takePendingStepUp("old")).toBeNull();
  });

  it.each([
    [{ kind: "link", federationConfigId: OKTA }, "Confirm linking Okta"],
    [{ kind: "unlink", linkId: "l1" }, "Confirm unlinking GitHub"],
  ])("opens the confirmation again after Try again (%o)", async (retryStepUp, name) => {
    apiMock.get.mockResolvedValue(res(stepUpListing("provider")));
    renderAt({ retryStepUp });
    expect(await screen.findByRole("group", { name })).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("announces and focuses an unlink made after a step-up", async () => {
    renderAt({ unlinkedProvider: "GitHub" });
    const status = await screen.findByRole("status");
    expect(status).toHaveTextContent("GitHub was unlinked from your account.");
    expect(status).toHaveFocus();
  });
});

function renderAt(state: unknown) {
  return render(
    <QueryClientProvider client={makeClient()}>
      <MemoryRouter initialEntries={[{ pathname: "/profile", state }]}>
        <LinkedProvidersSection />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
