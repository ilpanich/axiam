import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { StrictMode } from "react";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

const navigate = vi.fn();
vi.mock("react-router", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-router")>();
  return { ...actual, useNavigate: () => navigate };
});

import { SsoCallbackPage } from "./SsoCallbackPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import {
  peekInvitation,
  rememberInvitation,
  rememberPendingStepUp,
  takePendingLink,
  type StepUpAction,
} from "@/services/federationLinks";
import { dropStepUpToken, heldStepUpToken } from "@/services/factorProof";
import { useAuthStore, type AuthUser } from "@/stores/auth";

// H-134: the return of a new sign-in at a linked provider, started to confirm a
// change to the linked providers.

const OKTA = "11111111-2222-4333-8444-555555555555";
const BASE = "/api/v1/users/me/federation-links";
const PROOF = "proof-token-value";
const TOKEN = "c".repeat(64);
const LINK: StepUpAction = { kind: "link", federationConfigId: OKTA };
const UNLINK: StepUpAction = { kind: "unlink", linkId: "l1" };

const listing = {
  links: [
    { id: "l1", provider_name: "GitHub" },
    { id: "l2", provider_name: "Entra" },
  ],
  providers: [{ id: OKTA, provider_name: "Okta" }],
};

const assign = vi.fn();
const refusal = (status: number, data: Record<string, unknown>) => ({
  isAxiosError: true,
  response: { status, data },
});

function answer(url: string) {
  if (url === `${BASE}/step-up/complete`) {
    return Promise.resolve(res({ step_up_token: PROOF, expires_in_secs: 300 }));
  }
  return Promise.resolve(
    res({ authorize_url: "https://idp.example/link", state: "link-state", expires_in_secs: 600 }),
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  useAuthStore.setState({ isAuthenticated: true });
  apiMock.get.mockResolvedValue(res(listing));
  apiMock.post.mockImplementation(answer);
  apiMock.delete.mockResolvedValue(res(undefined));
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, origin: "https://spa.example", assign },
  });
});

function pend(action: StepUpAction) {
  rememberPendingStepUp({ state: "step-state", proofLinkId: "l2", action });
}

function arrive(query = "code=c&state=step-state") {
  return renderWithProviders(
    <StrictMode>
      <SsoCallbackPage />
    </StrictMode>,
    { route: `/auth/sso/callback?${query}` },
  );
}

const storedText = () =>
  Object.keys(sessionStorage)
    .map((k) => `${k}=${sessionStorage.getItem(k)}`)
    .join(";");

describe("SsoCallbackPage — step-up return", () => {
  it("completes, unlinks once with the token and returns to the profile", async () => {
    pend(UNLINK);
    arrive();
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/profile", {
        replace: true,
        state: { unlinkedProvider: "GitHub" },
      }),
    );
    expect(apiMock.post).toHaveBeenCalledExactlyOnceWith(`${BASE}/step-up/complete`, {
      state: "step-state",
      code: "c",
    });
    expect(apiMock.delete).toHaveBeenCalledExactlyOnceWith(`${BASE}/l1`, {
      data: { step_up_token: PROOF },
    });
    expect(storedText()).toBe("");
  });

  it("completes, starts the link with the token and leaves for the provider", async () => {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    pend(LINK);
    arrive();
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/link"));
    expect(apiMock.post).toHaveBeenCalledWith(`${BASE}/start`, {
      federation_config_id: OKTA,
      redirect_uri: "https://spa.example/auth/sso/callback",
      step_up_token: PROOF,
      invitation_token: TOKEN,
    });
    expect(peekInvitation()).toBeNull();
    // Nothing secret was stored, and the next return is an ordinary link.
    expect(storedText()).not.toContain(PROOF);
    expect(takePendingLink("link-state")).toEqual({ state: "link-state", providerName: "Okta" });
    expect(storedText()).toBe("");
  });

  it("holds the token for the MFA page and goes back to it (TA-30)", async () => {
    pend({ kind: "factors" });
    arrive();
    await vi.waitFor(() => expect(navigate).toHaveBeenCalledWith("/profile/mfa", { replace: true }));
    expect(heldStepUpToken()).toBe(PROOF);
    expect(storedText()).not.toContain(PROOF);
    dropStepUpToken();
  });

  describe("with a second factor (TA-30)", () => {
    const wanted = refusal(403, {
      error: "step_up_required",
      reason_code: "second_factor",
      message: "This account has a second factor.",
    });
    beforeEach(() => {
      useAuthStore.setState({ isAuthenticated: true, user: { id: "u1" } as AuthUser });
      apiMock.get.mockImplementation((url: string) =>
        Promise.resolve(
          res(url.endsWith("/mfa-methods") ? [{ method_id: "m1", method_type: "Totp" }] : listing),
        ),
      );
    });
    afterEach(() => useAuthStore.setState({ user: null }));

    const confirmWithCode = async () => {
      await userEvent.type(await screen.findByLabelText("Code from your authenticator app"), "111222");
      await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    };

    it("asks for the factor and repeats the change with the same token", async () => {
      apiMock.delete.mockRejectedValueOnce(wanted);
      pend(UNLINK);
      arrive();
      await confirmWithCode();
      await vi.waitFor(() =>
        expect(navigate).toHaveBeenCalledWith("/profile", {
          replace: true,
          state: { unlinkedProvider: "GitHub" },
        }),
      );
      expect(apiMock.delete).toHaveBeenLastCalledWith(`${BASE}/l1`, {
        data: { step_up_token: PROOF, factor_proof: { totp_code: "111222" } },
      });
      expect(apiMock.post).toHaveBeenCalledOnce();
    });

    it("explains a wrong code", async () => {
      apiMock.delete.mockRejectedValueOnce(wanted);
      apiMock.delete.mockRejectedValueOnce(
        refusal(401, { error: "authentication_failed", message: "x" }),
      );
      pend(UNLINK);
      arrive();
      await confirmWithCode();
      expect(await screen.findByRole("alert")).toHaveTextContent(
        /second factor was not accepted/,
      );
    });
  });

  it("does not run the action again when the return page is loaded again", async () => {
    pend(UNLINK);
    const first = arrive();
    await vi.waitFor(() => expect(apiMock.delete).toHaveBeenCalled());
    first.unmount();
    vi.clearAllMocks();
    arrive();
    expect(await screen.findByRole("alert")).toHaveTextContent(/nothing was done/);
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it.each(["code=c&state=other", "state=x&error=weird_raw_value", ""])(
    "sends nothing for a signed-in return with no pending action (%s)",
    async (query) => {
      arrive(query);
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(/Nothing in this tab is waiting/);
      expect(alert).not.toHaveTextContent("weird_raw_value");
      expect(alert).toHaveFocus();
      expect(screen.getByRole("link", { name: "Back to your profile" })).toBeInTheDocument();
      expect(apiMock.post).not.toHaveBeenCalled();
      expect(apiMock.get).not.toHaveBeenCalled();
    },
  );

  it("words a step-up reason code that arrives signed out", async () => {
    useAuthStore.setState({ isAuthenticated: false });
    arrive("state=x&error=sign_in_too_old");
    expect(await screen.findByRole("alert")).toHaveTextContent(/used an earlier sign-in/);
  });

  it.each([
    ["sign_in_too_old", /Entra used an earlier sign-in. Sign out there and try again./],
    ["sign_in_time_missing", /Entra did not say when you signed in/],
    ["provider_cannot_prove_sign_in", /Entra cannot confirm that you signed in just now/],
    ["access_denied", /Confirming with Entra was cancelled/],
    ["another_identity", /signed in at Entra with another account than the one linked here/],
    ["login_required", /sign in there first/],
    ["<b>raw</b>", /Entra could not confirm your sign-in. Nothing was changed./],
  ])("words ?error=%s itself and removes the pending action", async (code, expected) => {
    pend(LINK);
    arrive(`state=step-state&error=${encodeURIComponent(code)}`);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(expected);
    expect(alert).not.toHaveTextContent(code);
    expect(screen.getByRole("link", { name: "Try again" })).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(storedText()).toBe("");
  });

  it("refuses a return with no code", async () => {
    pend(UNLINK);
    arrive("state=step-state");
    expect(await screen.findByRole("alert")).toHaveTextContent(/incomplete/);
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(storedText()).toBe("");
  });

  it.each([
    ["sign_in_too_old", true],
    ["sign_in_time_missing", false],
    ["provider_cannot_prove_sign_in", false],
  ])("shows the server's message for %s (try again: %s)", async (reason_code, again) => {
    apiMock.post.mockRejectedValue(
      refusal(403, {
        error: "step_up_unavailable",
        reason_code,
        message: `server says ${reason_code.length}`,
      }),
    );
    pend(UNLINK);
    arrive();
    expect(await screen.findByRole("alert")).toHaveTextContent(`server says ${reason_code.length}`);
    expect(screen.queryByRole("link", { name: "Try again" }) !== null).toBe(again);
    expect(apiMock.delete).not.toHaveBeenCalled();
    expect(storedText()).toBe("");
  });

  it("shows what the server said when it refuses the confirmation", async () => {
    const message =
      "Authentication failed: you signed in with another Okta account than the one linked to this account";
    apiMock.post.mockRejectedValue(refusal(401, { error: "authentication_failed", message }));
    pend(UNLINK);
    arrive();
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it("offers Try again as a link back to the profile", async () => {
    pend(UNLINK);
    arrive("state=step-state&error=sign_in_too_old");
    const again = await screen.findByRole("link", { name: "Try again" });
    expect(again).toHaveAttribute("href", "/profile");
    await userEvent.click(again);
  });

  it.each<[string, StepUpAction, number, Record<string, unknown>, RegExp]>([
    ["start: step_up_required", LINK, 403, { error: "step_up_required", message: "Sign in again." }, /Sign in again\./],
    ["start: spent token", LINK, 401, { error: "authentication_failed", message: "x" }, /expired or was already used/],
    ["unlink: last way in", UNLINK, 409, { error: "conflict", message: "This is your only way to sign in." }, /only way to sign in/],
    ["unlink: spent token", UNLINK, 401, { error: "authentication_failed", message: "x" }, /expired or was already used/],
    ["unlink: no message", UNLINK, 500, {}, /could not be made/],
  ])("explains a refusal after the step-up (%s)", async (_n, action, status, data, expected) => {
    apiMock.post.mockImplementation((url: string) =>
      url === `${BASE}/start` ? Promise.reject(refusal(status, data)) : answer(url),
    );
    apiMock.delete.mockRejectedValue(refusal(status, data));
    pend(action);
    arrive();
    expect(await screen.findByRole("alert")).toHaveTextContent(expected);
    expect(assign).not.toHaveBeenCalled();
    expect(navigate).not.toHaveBeenCalled();
    expect(storedText()).toBe("");
  });

  it("still works when the listing cannot be read for the names", async () => {
    apiMock.get.mockImplementation((url: string) =>
      url === BASE ? Promise.reject(refusal(500, {})) : Promise.resolve(res({})),
    );
    pend(UNLINK);
    arrive();
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/profile", {
        replace: true,
        state: { unlinkedProvider: "The provider" },
      }),
    );
  });

  const managed = refusal(403, { reason_code: "managed_by_provider", message: "server text" });

  it.each([
    ["the confirmation", `${BASE}/step-up/complete`, LINK],
    ["the start of the link", `${BASE}/start`, LINK],
  ])("explains a managed account refused at %s", async (_name, refused, action) => {
    apiMock.post.mockImplementation((url: string) =>
      url === refused ? Promise.reject(managed) : answer(url),
    );
    pend(action);
    arrive();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/organization manages your sign-in providers/);
    expect(screen.queryByRole("link", { name: "Try again" })).toBeNull();
    expect(assign).not.toHaveBeenCalled();
  });

  it("explains a managed account refused at the removal", async () => {
    apiMock.delete.mockRejectedValue(managed);
    pend(UNLINK);
    arrive();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /organization manages your sign-in providers/,
    );
  });

  it.each([
    [400, { message: "this invitation is not valid" }],
    [403, { reason_code: "managed_by_provider" }],
  ])("drops an invitation the start after the step-up answers %s to", async (status, data) => {
    rememberInvitation({ federationConfigId: OKTA, token: TOKEN });
    apiMock.post.mockImplementation((url: string) =>
      url === `${BASE}/start` ? Promise.reject(refusal(status, data)) : answer(url),
    );
    pend(LINK);
    arrive();
    await screen.findByRole("alert");
    expect(apiMock.post).toHaveBeenCalledWith(
      `${BASE}/start`,
      expect.objectContaining({ invitation_token: TOKEN }),
    );
    expect(peekInvitation()).toBeNull();
  });
});
