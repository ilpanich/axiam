import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { StrictMode } from "react";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

const discoverable = vi.fn();
let conditionalAvailable = false;
vi.mock("@/services/webauthn", async () => {
  const actual = await vi.importActual<typeof import("@/services/webauthn")>(
    "@/services/webauthn",
  );
  return {
    ...actual,
    isWebauthnSupported: () => true,
    isConditionalMediationAvailable: () => Promise.resolve(conditionalAvailable),
    webauthnService: {
      authenticate: vi.fn(),
      authenticateDiscoverable: (...a: unknown[]) => discoverable(...a),
    },
  };
});

const navigate = vi.fn();
vi.mock("react-router", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-router")>();
  return { ...actual, useNavigate: () => navigate };
});

import { LoginPage } from "./LoginPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore } from "@/stores/auth";
import { readLinkOffer, rememberLinkOffer } from "@/services/linkOffer";
import {
  COMPLETE_URL,
  HOP,
  OFFER,
  OFFER_URL,
  linked,
  me,
  offerInfo,
  refusal,
  storedText,
} from "@/test/linkOfferFixtures";

const PASSWORD = `pw-${crypto.randomUUID()}`;
const KEEPALIVE = { adapter: "fetch", fetchOptions: { keepalive: true } };
const assign = vi.fn();
const providers = [
  { id: "p1", provider_kind: "github", display_name: "GitHub", protocol: "OAuth2" },
  { id: "p2", provider_kind: "generic", display_name: "Okta", protocol: "OidcConnect" },
];

let mfaMethods: unknown[] = [];

/** Answers by URL; `overrides` replaces one endpoint's answer. */
function server(overrides: Record<string, () => Promise<unknown>> = {}) {
  apiMock.post.mockImplementation((url: string) => {
    if (overrides[url]) return overrides[url]();
    if (url === OFFER_URL) return Promise.resolve(res(offerInfo));
    if (url === `${OFFER_URL}/decline`) return Promise.resolve(res(undefined));
    if (url === COMPLETE_URL) return Promise.resolve(linked);
    if (url === "/api/v1/auth/opaque/login/start") return Promise.reject(refusal(404));
    if (url === "/api/v1/auth/login") return Promise.resolve(res({ user: me.data.user }));
    if (url === "/api/v1/auth/mfa/verify") return Promise.resolve(res({ user: me.data.user }));
    return Promise.resolve(res(undefined));
  });
  apiMock.get.mockImplementation((url: string) => {
    if (overrides[url]) return overrides[url]();
    if (url === "/api/v1/auth/me") return Promise.resolve(me);
    if (url === "/api/v1/users/u1/mfa-methods") return Promise.resolve(res(mfaMethods));
    if (url === "/api/v1/auth/federation/providers") return Promise.resolve(res({ providers }));
    return Promise.reject(refusal(500));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  conditionalAvailable = false;
  mfaMethods = [];
  useAuthStore.getState().clearAuth();
  server();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, origin: "https://spa.example", assign },
  });
});
afterEach(() => useAuthStore.getState().clearAuth());

const open = (route = "/login") =>
  renderWithProviders(
    <StrictMode>
      <LoginPage />
    </StrictMode>,
    { route },
  );

const panel = () => screen.findByRole("region", { name: "You already have an account" });

async function signIn() {
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Sign in and link GitHub" }));
}

describe("LoginPage with a stored link offer", () => {
  it("shows what would be linked before any credential, and takes focus", async () => {
    rememberLinkOffer(OFFER, HOP);
    open();
    const region = await panel();
    expect(region).toHaveTextContent(
      "An account with the address ada@example.com exists here. Sign in to it once, and GitHub will be linked to it.",
    );
    expect(region).toHaveTextContent(
      "GitHub account to be linked: octo-ada (ada@example.com, reported by GitHub)",
    );
    expect(region).toHaveTextContent(
      "You can sign in any way you already use: password, passkey, or another provider.",
    );
    // Nothing says whether the account has a password.
    expect(region).not.toHaveTextContent(/no password|has a password/i);
    expect(screen.getByRole("heading", { name: "You already have an account" })).toHaveFocus();
    expect(screen.getByLabelText("Username or email")).toHaveValue("ada@example.com");
    expect(screen.getByText("acme/default")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Back" })).toBeNull();
    expect(await screen.findByRole("button", { name: /Okta/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /with GitHub/ })).toBeNull();
    expect(apiMock.post.mock.calls.filter(([u]) => u === OFFER_URL)).toHaveLength(1);
  });

  it("masks the account when the provider gave no name", async () => {
    server({
      [OFFER_URL]: () => Promise.resolve(res({ ...offerInfo, external_name: undefined })),
    });
    rememberLinkOffer(OFFER, undefined);
    open();
    expect(await panel()).toHaveTextContent(
      "GitHub account to be linked: ada@example.com (reported by GitHub)",
    );
  });

  it("speaks the language the hop asked for", async () => {
    rememberLinkOffer(OFFER, HOP);
    open("/login?ui_locale=it");
    expect(await screen.findByRole("region", { name: "Hai già un account" })).toBeInTheDocument();
  });

  it("links after the password sign-in and resumes the pending request", async () => {
    rememberLinkOffer(OFFER, HOP);
    open(`/login?return_to=${encodeURIComponent(HOP.returnTo)}`);
    await panel();
    await signIn();
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(apiMock.post.mock.calls.filter(([u]) => u === COMPLETE_URL)).toEqual([
      [COMPLETE_URL, { offer: OFFER }],
    ]);
    expect(storedText()).not.toContain(OFFER);
  });

  it("goes to the dashboard with the notice when no request was pending", async () => {
    rememberLinkOffer(OFFER, undefined);
    open();
    await panel();
    await signIn();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", {
        state: { linkedNotice: { provider: "GitHub", locale: "en" } },
      }),
    );
  });

  it("keeps the offer and says today's message after a wrong password", async () => {
    server({ "/api/v1/auth/login": () => Promise.reject(refusal(401)) });
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent(/Invalid credentials/);
    expect(readLinkOffer()).not.toBeNull();
    expect(apiMock.post).not.toHaveBeenCalledWith(COMPLETE_URL, expect.anything());
  });

  it("keeps the first lines over the code field and links after TOTP", async () => {
    server({
      "/api/v1/auth/login": () =>
        Promise.resolve(res({ mfa_required: true, challenge_token: "c" })),
    });
    rememberLinkOffer(OFFER, undefined);
    open();
    await panel();
    await signIn();
    const code = await screen.findByLabelText(/code/i);
    expect(code).toHaveFocus();
    const region = await panel();
    expect(region).toHaveTextContent("GitHub will be linked to it");
    expect(region).not.toHaveTextContent("to be linked:");
    expect(apiMock.post).not.toHaveBeenCalledWith(COMPLETE_URL, expect.anything());
    await userEvent.type(code, "123456");
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard", expect.anything()));
    expect(apiMock.post).toHaveBeenCalledWith(COMPLETE_URL, { offer: OFFER });
  });

  it("carries the pending request to forced MFA set-up without linking", async () => {
    server({
      "/api/v1/auth/login": () =>
        Promise.resolve(res({ mfa_setup_required: true, setup_token: "s" })),
    });
    rememberLinkOffer(OFFER, HOP);
    open(`/login?return_to=${encodeURIComponent(HOP.returnTo)}`);
    await panel();
    await signIn();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith(expect.stringContaining("/auth/mfa-setup?")),
    );
    expect(readLinkOffer()).not.toBeNull();
    expect(apiMock.post).not.toHaveBeenCalledWith(COMPLETE_URL, expect.anything());
  });

  it("declines, forgets the offer and keeps the sign-in page and the hop", async () => {
    rememberLinkOffer(OFFER, HOP);
    open(`/login?return_to=${encodeURIComponent(HOP.returnTo)}`);
    await panel();
    await userEvent.click(screen.getByRole("button", { name: "Do not link GitHub" }));
    expect(screen.queryByRole("region", { name: "You already have an account" })).toBeNull();
    expect(apiMock.post).toHaveBeenCalledWith(`${OFFER_URL}/decline`, { offer: OFFER }, KEEPALIVE);
    expect(readLinkOffer()).toBeNull();
    expect(screen.getByLabelText("Username or email")).toHaveValue("");
    expect(screen.getByLabelText("Username or email")).toHaveFocus();
    expect(await screen.findByRole("button", { name: /GitHub/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  });

  it("says an expired offer took too long and shows the ordinary page", async () => {
    server({ [OFFER_URL]: () => Promise.reject(refusal(401)) });
    rememberLinkOffer(OFFER, HOP, "GitHub");
    open();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This took too long. Sign in with GitHub again.",
    );
    expect(screen.getByLabelText("Organization slug")).toBeInTheDocument();
    expect(readLinkOffer()).toBeNull();
  });

  it("asks for nothing while the offer cannot be shown, and can retry", async () => {
    let calls = 0;
    server({
      [OFFER_URL]: () =>
        calls++ === 0 ? Promise.reject(refusal(500)) : Promise.resolve(res(offerInfo)),
    });
    rememberLinkOffer(OFFER, HOP);
    open();
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not be checked/);
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(screen.queryByLabelText("Organization slug")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await panel()).toBeInTheDocument();
  });

  it("goes on without linking when the offer cannot be shown", async () => {
    server({ [OFFER_URL]: () => Promise.reject(refusal(500)) });
    rememberLinkOffer(OFFER, HOP);
    open();
    await userEvent.click(
      await screen.findByRole("button", { name: "Continue without linking" }),
    );
    expect(screen.getByLabelText("Organization slug")).toBeInTheDocument();
    expect(readLinkOffer()).toBeNull();
  });

  it("starts no provider and no passkey autofill by itself", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    conditionalAvailable = true;
    server({ [OFFER_URL]: () => Promise.reject(refusal(500)) });
    rememberLinkOffer(OFFER, HOP);
    open("/login?org=acme&idp=11111111-2222-4333-8444-555555555555");
    await screen.findByRole("alert");
    await vi.advanceTimersByTimeAsync(5000);
    expect(discoverable).not.toHaveBeenCalled();
    expect(screen.queryByTestId("idp-auto-redirect")).toBeNull();
    vi.useRealTimers();
  });

  async function signInExpecting(complete: unknown, route = "/login") {
    server({ [COMPLETE_URL]: () => Promise.reject(complete) });
    rememberLinkOffer(OFFER, HOP);
    open(route);
    await panel();
    await signIn();
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveFocus();
    return alert;
  }

  it("says the link was not made after a refusal, and continues where it was going", async () => {
    const alert = await signInExpecting(refusal(401, { reason_code: "link_offer_invalid" }));
    expect(alert).toHaveTextContent(
      "You are signed in, but GitHub was not linked. Try again with GitHub, or link it in your profile.",
    );
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
    expect(readLinkOffer()).toBeNull();
  });

  it("shows the server's sentence for an identity linked elsewhere", async () => {
    const alert = await signInExpecting(
      refusal(409, { error: "conflict", message: "Linked to another account." }),
    );
    expect(alert).toHaveTextContent("Linked to another account.");
    expect(screen.getByRole("button", { name: "Continue" })).toBeInTheDocument();
  });

  it("lets a person with no way to prove continue without linking", async () => {
    const alert = await signInExpecting(
      refusal(403, { error: "step_up_unavailable", message: "Ask your administrator." }),
    );
    expect(alert).toHaveTextContent("Ask your administrator.");
    expect(readLinkOffer()).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Continue without linking" }));
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
  });

  const otherAccount = refusal(409, {
    error: "conflict",
    reason_code: "signed_in_to_another_account",
  });

  it("names both accounts when another one was signed in to, and continues as it", async () => {
    const alert = await signInExpecting(otherAccount);
    expect(alert).toHaveTextContent(
      "You signed in as bob. That is not the account with the address ada@example.com, so GitHub was not linked.",
    );
    expect(readLinkOffer()).not.toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Continue as bob" }));
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
    expect(readLinkOffer()).toBeNull();
  });

  it("signs out and returns to the sign-in page with the offer kept", async () => {
    await signInExpecting(otherAccount);
    await userEvent.click(screen.getByRole("button", { name: "Sign in to the other account" }));
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        `/login?${new URLSearchParams({ return_to: HOP.returnTo })}`,
      ),
    );
    expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/logout");
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
    expect(readLinkOffer()).not.toBeNull();
  });

  const required = refusal(403, { error: "step_up_required", message: "Sign in again." });
  const links = () =>
    Promise.resolve(
      res({
        links: [
          { id: "l2", provider_name: "Okta", can_step_up: true },
          { id: "l3", provider_name: "GitHub", can_step_up: false },
        ],
        providers: [],
      }),
    );

  it("asks for a new sign-in at a linked provider, keeping the offer", async () => {
    server({
      [COMPLETE_URL]: () => Promise.reject(required),
      "/api/v1/users/me/federation-links": links,
      "/api/v1/users/me/federation-links/step-up/start": () =>
        Promise.resolve(res({ authorize_url: "https://idp.example/x", state: "st" })),
    });
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent("Sign in again.");
    expect(screen.queryByRole("button", { name: "Confirm with GitHub" })).toBeNull();
    expect(
      screen.getByRole("button", { name: "Continue without linking" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Confirm with Okta" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/x"));
    expect(readLinkOffer()).not.toBeNull();
    expect(sessionStorage.getItem("axiam.federationLink.stepUp")).toBe(
      '{"state":"st","proofLinkId":"l2","action":{"kind":"offer"}}',
    );
  });

  it("says why the new sign-in could not be started", async () => {
    server({
      [COMPLETE_URL]: () => Promise.reject(required),
      "/api/v1/users/me/federation-links": links,
      "/api/v1/users/me/federation-links/step-up/start": () => Promise.reject(refusal(500)),
    });
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    await userEvent.click(await screen.findByRole("button", { name: "Confirm with Okta" }));
    expect(
      await screen.findByText("Could not start confirming with Okta."),
    ).toBeInTheDocument();
  });

  const passwordNeeded = refusal(403, {
    error: "step_up_required",
    reason_code: "current_password",
    message: "x",
  });
  const completions = () => apiMock.post.mock.calls.filter(([u]) => u === COMPLETE_URL);

  /** complete: asks for the password, then answers with `answers` in turn. */
  async function reachPassword(...answers: (() => Promise<unknown>)[]) {
    let n = 0;
    server({
      [COMPLETE_URL]: () => (n++ === 0 ? Promise.reject(passwordNeeded) : answers[n - 2]()),
    });
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Confirm with your password to link GitHub to your account.",
    );
  }

  async function confirmWith(value: string) {
    await userEvent.type(screen.getByLabelText("Password"), value);
    await userEvent.click(screen.getByRole("button", { name: "Link GitHub" }));
  }

  it("asks for the account's password and links with it", async () => {
    await reachPassword(() => Promise.resolve(linked));
    expect(screen.getByRole("button", { name: "Link GitHub" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Confirm with/ })).toBeNull();
    await confirmWith(PASSWORD);
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(completions()[1][1]).toEqual({ offer: OFFER, current_password: PASSWORD });
    expect(storedText()).not.toContain(PASSWORD);
    expect(readLinkOffer()).toBeNull();
  });

  // TA-30: the account has a second factor, which the password does not replace.
  it("sends the second factor of the account with its password", async () => {
    mfaMethods = [{ method_id: "m1", method_type: "Totp" }];
    await reachPassword(() => Promise.resolve(linked));
    const code = await screen.findByLabelText("Code from your authenticator app");
    await confirmWith(PASSWORD);
    expect(completions()).toHaveLength(1);
    await userEvent.type(code, "111222");
    await confirmWith(PASSWORD);
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(completions()[1][1]).toEqual({
      offer: OFFER,
      current_password: PASSWORD,
      factor_proof: { totp_code: "111222" },
    });
  });

  it("shows the server's message for a wrong password and keeps the offer and field", async () => {
    await reachPassword(
      () => Promise.reject(refusal(401, { message: "Wrong password." })),
      () => Promise.resolve(linked),
    );
    await confirmWith("wrong");
    const error = await screen.findByText("Wrong password.");
    expect(error).toHaveFocus();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(readLinkOffer()).not.toBeNull();
    await confirmWith(PASSWORD);
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
  });

  it("declines, without waiting, when going on without the link", async () => {
    await reachPassword();
    apiMock.post.mockImplementation(() => new Promise(() => undefined));
    await userEvent.click(screen.getByRole("button", { name: "Continue without linking" }));
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
    expect(apiMock.post).toHaveBeenCalledWith(`${OFFER_URL}/decline`, { offer: OFFER }, KEEPALIVE);
    expect(readLinkOffer()).toBeNull();
  });

  it("declines when nothing can confirm the link and the person goes on", async () => {
    server({
      [COMPLETE_URL]: () =>
        Promise.reject(refusal(403, { error: "step_up_unavailable", message: "No way." })),
    });
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    await userEvent.click(
      await screen.findByRole("button", { name: "Continue without linking" }),
    );
    expect(apiMock.post).toHaveBeenCalledWith(`${OFFER_URL}/decline`, { offer: OFFER }, KEEPALIVE);
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
  });

  it("asks again, with the server's message, when password attempts are limited", async () => {
    await reachPassword(() => Promise.reject(refusal(429, { message: "Too many attempts." })));
    await confirmWith(PASSWORD);
    expect(await screen.findByText("Too many attempts.")).toBeInTheDocument();
    expect(readLinkOffer()).not.toBeNull();
  });

  it("offers to switch account when the offer could not be described", async () => {
    server({
      [COMPLETE_URL]: () =>
        Promise.reject(refusal(409, { reason_code: "signed_in_to_another_account" })),
    });
    rememberLinkOffer(OFFER, HOP, "GitHub");
    open();
    await panel();
    apiMock.post.mockImplementation(
      (
        (before) => (url: string, body?: unknown) =>
          url === OFFER_URL ? Promise.reject(refusal(429)) : before(url, body)
      )(apiMock.post.getMockImplementation()!),
    );
    await signIn();
    expect(
      await screen.findByRole("button", { name: "Sign in to the other account" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "You are signed in as bob, which is not the account GitHub is to be linked to.",
    );
    expect(readLinkOffer()).not.toBeNull();
  });

  it("asks to sign in again when the session has ended, keeping the offer", async () => {
    server({
      [COMPLETE_URL]: () => Promise.reject(refusal(401, { error: "authentication_failed" })),
    });
    rememberLinkOffer(OFFER, HOP, "GitHub");
    open();
    await panel();
    await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Your session has ended. Sign in again to finish linking GitHub.",
    );
    expect(screen.queryByRole("button", { name: "Continue without linking" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Sign in again" }));
    await waitFor(() => expect(assign).toHaveBeenCalled());
    expect(readLinkOffer()).not.toBeNull();
  });

  it("stops asking for the password once the offer is gone", async () => {
    await reachPassword(() =>
      Promise.reject(refusal(401, { reason_code: "link_offer_invalid", message: "x" })),
    );
    await confirmWith(PASSWORD);
    expect(await screen.findByText(/GitHub was not linked/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(readLinkOffer()).toBeNull();
  });

  it("offers to try again after a server failure", async () => {
    await reachPassword(
      () => Promise.reject(refusal(503)),
      () => Promise.resolve(linked),
    );
    await confirmWith(PASSWORD);
    expect(await screen.findByText(/GitHub could not be linked just now/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue without linking" })).toBeInTheDocument();
    expect(readLinkOffer()).not.toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(completions()[2][1]).toEqual({ offer: OFFER });
  });

  it.each([
    ["it", /Conferma con la tua password per collegare GitHub/, "Collega GitHub"],
    ["fr", /Confirmez avec votre mot de passe pour associer GitHub/, "Associer GitHub"],
    ["de", /Bestätigen Sie mit Ihrem Passwort, um GitHub/, "GitHub verknüpfen"],
    ["es", /Confirme con su contraseña para vincular GitHub/, "Vincular GitHub"],
  ] as const)("asks for the password in %s", async (locale, prompt, button) => {
    server({ [COMPLETE_URL]: () => Promise.reject(passwordNeeded) });
    rememberLinkOffer(OFFER, undefined);
    open(`/login?ui_locale=${locale}`);
    await screen.findByRole("region");
    await userEvent.type(document.getElementById("password")!, PASSWORD);
    await userEvent.click(document.getElementById("login-credentials-submit")!);
    expect(await screen.findByRole("alert")).toHaveTextContent(prompt);
    expect(screen.getByRole("button", { name: button })).toBeInTheDocument();
  });

  it.each([
    ["by its configuration id", { federation_config_id: "p2" }, /GitHub/, /Okta/],
    ["by name and kind without one", {}, /Okta/, /GitHub/],
  ])("leaves out the provider just used %s", async (_n, extra, shown, hidden) => {
    server({ [OFFER_URL]: () => Promise.resolve(res({ ...offerInfo, ...extra })) });
    rememberLinkOffer(OFFER, undefined);
    open();
    await panel();
    const list = await screen.findByRole("list");
    expect(list).toHaveTextContent(shown);
    expect(list).not.toHaveTextContent(hidden);
  });

  it("redeems the offer once, whatever signs in", async () => {
    conditionalAvailable = true;
    discoverable.mockResolvedValue(undefined);
    rememberLinkOffer(OFFER, undefined);
    open();
    await panel();
    await waitFor(() => expect(navigate).toHaveBeenCalled());
    expect(apiMock.post.mock.calls.filter(([u]) => u === COMPLETE_URL)).toHaveLength(1);
  });

  const managed = refusal(403, { reason_code: "managed_by_provider", message: "server text" });
  const MANAGED = "Your organization manages your sign-in providers, so nothing was linked. An administrator can remove one, or invite you to link another.";

  it.each([
    ["on completing the offer", { [COMPLETE_URL]: () => Promise.reject(managed) }],
    [
      "on starting the confirmation",
      {
        [COMPLETE_URL]: () => Promise.reject(required),
        "/api/v1/users/me/federation-links": links,
        "/api/v1/users/me/federation-links/step-up/start": () => Promise.reject(managed),
      },
    ],
  ])("explains a managed account %s and goes on signed in", async (when, overrides) => {
    server(overrides);
    rememberLinkOffer(OFFER, HOP);
    open();
    await panel();
    await signIn();
    if (when === "on starting the confirmation") {
      await userEvent.click(await screen.findByRole("button", { name: "Confirm with Okta" }));
    }
    expect(await screen.findByText(MANAGED, { exact: false })).toHaveFocus();
    expect(screen.queryByText("server text")).toBeNull();
    expect(readLinkOffer()).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(assign).toHaveBeenCalledWith(HOP.returnTo);
    // The server keeps the offer; nothing here declines it.
    expect(apiMock.post).not.toHaveBeenCalledWith(
      `${OFFER_URL}/decline`,
      expect.anything(),
      expect.anything(),
    );
  });
});
