import { describe, it, expect, vi, beforeEach } from "vitest";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import {
  clearLinkOffer,
  finishWithLinkOffer,
  parseOfferToken,
  readLinkOffer,
  rememberLinkOffer,
} from "./linkOffer";
import {
  COMPLETE_URL,
  HOP,
  OFFER,
  OFFER_URL,
  linked,
  offerInfo,
  refusal,
  storedText,
} from "@/test/linkOfferFixtures";

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
});

/** describe answers; complete resolves or rejects with `complete`. */
function server(complete: unknown, reject = false, describeFails?: number) {
  apiMock.post.mockImplementation((url: string) => {
    if (url === OFFER_URL) {
      return describeFails
        ? Promise.reject(refusal(describeFails))
        : Promise.resolve(res(offerInfo));
    }
    return reject ? Promise.reject(complete) : Promise.resolve(complete);
  });
}

describe("the stored offer", () => {
  it("holds the offer and the hop only, and validates both when read", () => {
    expect(rememberLinkOffer(OFFER, HOP, "GitHub")).toBe(true);
    expect(JSON.parse(sessionStorage.getItem("axiam.sso.link-offer")!)).toEqual({
      offer: OFFER,
      hop: HOP,
    });
    expect(readLinkOffer()).toEqual({ offer: OFFER, hop: HOP });
    clearLinkOffer();
    expect(readLinkOffer()).toBeNull();
  });

  it.each([
    "not json",
    JSON.stringify({ offer: 7 }),
    JSON.stringify({ offer: "short" }),
    JSON.stringify({ offer: "has spaces and is long enough to pass" }),
  ])("refuses %s", (raw) => {
    sessionStorage.setItem("axiam.sso.link-offer", raw);
    expect(readLinkOffer()).toBeNull();
  });

  it("drops a hop that does not pass the return_to rules", () => {
    sessionStorage.setItem(
      "axiam.sso.link-offer",
      JSON.stringify({ offer: OFFER, hop: { returnTo: "https://evil.example/x" } }),
    );
    expect(readLinkOffer()).toEqual({ offer: OFFER });
  });

  it("reports storage that refuses", () => {
    const spy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    expect(rememberLinkOffer(OFFER, undefined)).toBe(false);
    spy.mockRestore();
  });

  it.each([null, 3, "", "a b", "x".repeat(600)])("parses no token from %s", (raw) => {
    expect(parseOfferToken(raw)).toBeNull();
  });
});

describe("finishWithLinkOffer", () => {
  it("does nothing without an offer", async () => {
    await expect(finishWithLinkOffer()).resolves.toEqual({ kind: "none" });
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("links, sends the proof given and removes the offer", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(linked);
    await expect(finishWithLinkOffer({ step_up_token: "t" })).resolves.toEqual({
      kind: "linked",
      providerName: "GitHub",
      hop: HOP,
    });
    expect(apiMock.post).toHaveBeenCalledWith(COMPLETE_URL, {
      offer: OFFER,
      step_up_token: "t",
    });
    expect(storedText()).toBe("");
  });

  it.each([
    ["expired", refusal(401, { reason_code: "link_offer_invalid" }), "not_linked"],
    ["refused with a proof error", refusal(400, { error: "validation_error" }), "not_linked"],
    ["linked elsewhere", refusal(409, { error: "conflict", message: "Taken." }), "refused"],
    ["no way to prove", refusal(403, { error: "step_up_unavailable", message: "No." }), "refused"],
  ])("removes the offer when it is %s", async (_n, err, kind) => {
    rememberLinkOffer(OFFER, HOP);
    server(err, true);
    await expect(finishWithLinkOffer()).resolves.toMatchObject({ kind, hop: HOP });
    expect(readLinkOffer()).toBeNull();
  });

  const invalid = refusal(401, { reason_code: "link_offer_invalid" });
  const password = { current_password: "pw" };

  it("takes link_offer_invalid as the offer being gone, also after a password", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(invalid, true);
    await expect(finishWithLinkOffer(password)).resolves.toMatchObject({ kind: "not_linked" });
    expect(readLinkOffer()).toBeNull();
  });

  it.each([
    ["a server error", refusal(500)],
    ["an unavailable server", refusal(503)],
    ["a network error", new Error("Network Error")],
  ])("keeps the offer after %s, with or without a password", async (_n, err) => {
    rememberLinkOffer(OFFER, HOP);
    server(err, true);
    for (const proof of [undefined, password]) {
      await expect(finishWithLinkOffer(proof)).resolves.toEqual({
        kind: "retry",
        providerName: "GitHub",
        hop: HOP,
      });
    }
    expect(readLinkOffer()).not.toBeNull();
  });

  it("keeps the offer when the first complete is rate limited", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(refusal(429), true);
    await expect(finishWithLinkOffer()).resolves.toEqual({
      kind: "retry",
      providerName: "GitHub",
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });

  it("keeps the offer for another account when it could not be described", async () => {
    rememberLinkOffer(OFFER, HOP, "GitHub");
    server(
      refusal(409, { error: "conflict", reason_code: "signed_in_to_another_account" }),
      true,
      429,
    );
    await expect(finishWithLinkOffer()).resolves.toEqual({
      kind: "other_account",
      providerName: "GitHub",
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });

  it("keeps the offer when the session cannot be renewed", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(refusal(401, { error: "authentication_failed" }), true);
    await expect(finishWithLinkOffer()).resolves.toEqual({
      kind: "sign_in_again",
      providerName: "GitHub",
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });

  it("does not send a password when the session cannot be renewed", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(linked);
    apiMock.get.mockRejectedValue(refusal(401));
    await expect(finishWithLinkOffer(password)).resolves.toMatchObject({ kind: "sign_in_again" });
    expect(apiMock.post.mock.calls.some(([u]) => u === COMPLETE_URL)).toBe(false);
    expect(readLinkOffer()).not.toBeNull();
  });

  it.each([401, 400])("keeps the offer after %i for a step-up token", async (status) => {
    rememberLinkOffer(OFFER, HOP);
    server(refusal(status), true);
    await expect(finishWithLinkOffer({ step_up_token: "t" })).resolves.toEqual({
      kind: "retry",
      providerName: "GitHub",
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });

  it("does not call complete when the offer has expired already", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(linked, false, 401);
    await expect(finishWithLinkOffer()).resolves.toMatchObject({ kind: "not_linked" });
    expect(apiMock.post).toHaveBeenCalledTimes(1);
    expect(readLinkOffer()).toBeNull();
  });

  it("still completes when the offer cannot be described", async () => {
    rememberLinkOffer(OFFER, undefined);
    server(linked, false, 500);
    await expect(finishWithLinkOffer()).resolves.toMatchObject({ kind: "linked" });
  });

  it("keeps the offer after another account was signed in to", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(refusal(409, { error: "conflict", reason_code: "signed_in_to_another_account" }), true);
    await expect(finishWithLinkOffer()).resolves.toEqual({
      kind: "other_account",
      providerName: "GitHub",
      email: "ada@example.com",
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });

  it("keeps the offer for a step-up and lists the links that can confirm", async () => {
    rememberLinkOffer(OFFER, HOP);
    server(refusal(403, { error: "step_up_required", message: "Sign in again." }), true);
    apiMock.get.mockRejectedValue(refusal(500));
    await expect(finishWithLinkOffer()).resolves.toEqual({
      kind: "step_up_required",
      message: "Sign in again.",
      proofLinks: [],
      hop: HOP,
    });
    expect(readLinkOffer()).not.toBeNull();
  });
});
