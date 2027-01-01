import { describe, it, expect, vi, beforeEach } from "vitest";
import { StrictMode } from "react";
import { screen, waitFor } from "@testing-library/react";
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
import { useAuthStore, type AuthUser } from "@/stores/auth";
import { rememberPendingSso } from "@/services/ssoLogin";
import { rememberPendingStepUp } from "@/services/federationLinks";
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

const assign = vi.fn();
const replaceState = vi.spyOn(window.history, "replaceState");
const HOP_LOGIN = `/login?${new URLSearchParams({ return_to: HOP.returnTo })}`;
const FORM = `error=account_exists&state=st&axiam_link_offer=${OFFER}`;
const STEP_UP = "/api/v1/users/me/federation-links/step-up/complete";

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  useAuthStore.getState().clearAuth();
  apiMock.get.mockImplementation((url: string) =>
    Promise.resolve(
      url === "/api/v1/auth/me"
        ? me
        : res({ links: [{ id: "l2", provider_name: "Okta", can_step_up: true }], providers: [] }),
    ),
  );
  apiMock.post.mockResolvedValue(res({}));
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...window.location, origin: "https://spa.example", assign },
  });
});

const pending = () =>
  rememberPendingSso({ protocol: "OidcConnect", displayName: "GitHub", state: "st", hop: HOP });

const arrive = (query: string) =>
  renderWithProviders(
    <StrictMode>
      <SsoCallbackPage />
    </StrictMode>,
    { route: `/auth/sso/callback?${query}` },
  );

const conflict = refusal(409, {
  error: "conflict",
  message: "Not linked.",
  link_offer: OFFER,
});

describe("SsoCallbackPage — a link offer", () => {
  it("keeps the offer of a 409 and goes to the sign-in page with the hop", async () => {
    pending();
    apiMock.post.mockRejectedValue(conflict);
    arrive("code=c&state=st");
    await waitFor(() => expect(navigate).toHaveBeenCalledWith(HOP_LOGIN, { replace: true }));
    expect(readLinkOffer()).toEqual({ offer: OFFER, hop: HOP });
    expect(navigate.mock.calls[0][0]).not.toContain("idp");
  });

  it("says today's sentence for a 409 without an offer", async () => {
    pending();
    apiMock.post.mockRejectedValue(refusal(409, { error: "conflict" }));
    arrive("code=c&state=st");
    expect(await screen.findByRole("alert")).toHaveTextContent(/not linked to GitHub/);
    expect(readLinkOffer()).toBeNull();
  });

  it("takes the offer of a cross-site return and cleans the address bar first", async () => {
    pending();
    arrive(FORM);
    await waitFor(() => expect(navigate).toHaveBeenCalledWith(HOP_LOGIN, { replace: true }));
    expect(replaceState).toHaveBeenCalled();
    expect(readLinkOffer()).toEqual({ offer: OFFER, hop: HOP });
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it.each([
    ["another state", `error=account_exists&state=other&axiam_link_offer=${OFFER}`, true],
    ["no sign-in pending", FORM, false],
    ["no offer", "error=account_exists&state=st", true],
    ["a malformed offer", "error=account_exists&state=st&axiam_link_offer=x", true],
  ])("ignores the offer with %s", async (_n, query, withPending) => {
    if (withPending) pending();
    arrive(query);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/This account is not linked to/);
    expect(alert).not.toHaveTextContent("account_exists");
    expect(alert).not.toHaveTextContent(OFFER);
    expect(readLinkOffer()).toBeNull();
    expect(navigate).not.toHaveBeenCalled();
  });

  it("says today's sentence when the offer cannot be stored", async () => {
    pending();
    const spy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    arrive(FORM);
    expect(await screen.findByRole("alert")).toHaveTextContent(/not linked to GitHub/);
    spy.mockRestore();
  });

  it("redeems the offer after a sign-in with another provider and resumes", async () => {
    rememberLinkOffer(OFFER, HOP);
    pending();
    apiMock.post.mockImplementation((url: string) =>
      Promise.resolve(
        url === OFFER_URL ? res(offerInfo) : url === COMPLETE_URL ? linked : res({}),
      ),
    );
    arrive("code=c&state=st");
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(apiMock.post.mock.calls.filter(([u]) => u === COMPLETE_URL)).toHaveLength(1);
    expect(readLinkOffer()).toBeNull();
  });

  it("asks for a step-up after a provider sign-in, without holding the person", async () => {
    rememberLinkOffer(OFFER, HOP);
    pending();
    apiMock.post.mockImplementation((url: string) => {
      if (url === OFFER_URL) return Promise.resolve(res(offerInfo));
      if (url === COMPLETE_URL) {
        return Promise.reject(refusal(403, { error: "step_up_required", message: "Again." }));
      }
      return Promise.resolve(res({}));
    });
    arrive("code=c&state=st");
    expect(await screen.findByRole("button", { name: "Confirm with Okta" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue without linking" })).toBeInTheDocument();
  });

  function returnFromStepUp(query: string) {
    useAuthStore.setState({ isAuthenticated: true });
    rememberLinkOffer(OFFER, HOP);
    rememberPendingStepUp({ state: "step", proofLinkId: "l2", action: { kind: "offer" } });
    arrive(query);
  }

  it("completes the step-up and links with the token, once", async () => {
    apiMock.post.mockImplementation((url: string) =>
      Promise.resolve(
        url === STEP_UP
          ? res({ step_up_token: "proof-token", expires_in_secs: 300 })
          : url === OFFER_URL
            ? res(offerInfo)
            : linked,
      ),
    );
    returnFromStepUp("code=c&state=step");
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(apiMock.post.mock.calls.filter(([u]) => u === COMPLETE_URL)).toEqual([
      [COMPLETE_URL, { offer: OFFER, step_up_token: "proof-token" }],
    ]);
    expect(storedText()).not.toContain("proof-token");
    expect(readLinkOffer()).toBeNull();
  });

  it("asks for the second factor and repeats the link with the same token (TA-30)", async () => {
    const answer = apiMock.get.getMockImplementation()!;
    apiMock.get.mockImplementation((url: string) =>
      url.endsWith("/mfa-methods")
        ? Promise.resolve(res([{ method_id: "m1", method_type: "Totp" }]))
        : answer(url),
    );
    useAuthStore.setState({ user: { id: "u1" } as AuthUser });
    apiMock.post.mockImplementation((url: string, body?: { factor_proof?: unknown }) => {
      if (url === STEP_UP) {
        return Promise.resolve(res({ step_up_token: "proof-token", expires_in_secs: 300 }));
      }
      if (url === OFFER_URL) return Promise.resolve(res(offerInfo));
      return body?.factor_proof
        ? Promise.resolve(linked)
        : Promise.reject(
            refusal(403, { error: "step_up_required", reason_code: "second_factor", message: "x" }),
          );
    });
    returnFromStepUp("code=c&state=step");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Confirm with your second factor to link GitHub to your account.",
    );
    await userEvent.type(await screen.findByLabelText("Code from your authenticator app"), "111222");
    await userEvent.click(screen.getByRole("button", { name: "Link GitHub" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith(HOP.returnTo));
    expect(apiMock.post).toHaveBeenCalledWith(COMPLETE_URL, {
      offer: OFFER,
      step_up_token: "proof-token",
      factor_proof: { totp_code: "111222" },
    });
  });

  it.each([
    ["a cancellation", "state=step&error=access_denied", undefined, /Okta could not confirm/, true],
    ["no code", "state=step", undefined, /Okta could not confirm/, true],
    [
      "another account at the provider",
      "state=step&error=another_identity",
      undefined,
      /signed in at Okta with another account than the one linked here/,
      true,
    ],
    [
      "a sign-in too old",
      "code=c&state=step",
      refusal(403, { error: "step_up_unavailable", reason_code: "sign_in_too_old", message: "Old." }),
      /Old\./,
      true,
    ],
    [
      "a refusal with the server's reason",
      "code=c&state=step",
      refusal(401, { error: "authentication_failed", message: "Another session started this." }),
      /Okta could not confirm .* Another session started this\./,
      false,
    ],
    [
      "a spent confirmation",
      "code=c&state=step",
      refusal(401, { error: "authentication_failed" }),
      /Okta could not confirm/,
      false,
    ],
  ])("offers to go on after %s", async (_n, query, err, message, again) => {
    if (err) apiMock.post.mockRejectedValue(err);
    returnFromStepUp(query);
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(screen.queryByRole("button", { name: "Confirm with Okta" }) !== null).toBe(again);
    expect(screen.getByRole("button", { name: "Continue without linking" })).toBeInTheDocument();
    expect(readLinkOffer()).not.toBeNull();
  });

  it("goes on signed in when the step-up of an offer is refused as managed", async () => {
    apiMock.post.mockRejectedValue(refusal(403, { reason_code: "managed_by_provider" }));
    returnFromStepUp("code=c&state=step");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Your organization manages your sign-in providers, so nothing was linked.",
    );
    expect(screen.queryByRole("button", { name: "Confirm with Okta" })).toBeNull();
    expect(screen.getByRole("button", { name: "Continue" })).toBeInTheDocument();
    expect(readLinkOffer()).toBeNull();
  });
});
