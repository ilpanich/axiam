import { describe, it, expect, vi, beforeEach } from "vitest";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import {
  clearInvitation,
  federationLinksService,
  parseInvitation,
  peekInvitation,
  rememberInvitation,
  rememberPendingLink,
  takePendingLink,
} from "./federationLinks";

const CONFIG = "11111111-2222-4333-8444-555555555555";
const TOKEN = "a".repeat(64);

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
});

describe("federationLinksService", () => {
  it("lists, starts, completes, unlinks and invites at the U-2b routes", async () => {
    apiMock.get.mockResolvedValue(res({ links: [], providers: [] }));
    apiMock.post.mockResolvedValue(res({}));
    apiMock.delete.mockResolvedValue(res(null));

    await federationLinksService.listMine();
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/users/me/federation-links");

    await federationLinksService.start({
      federation_config_id: CONFIG,
      redirect_uri: "https://spa.example/auth/sso/callback",
      current_password: "pw",
    });
    expect(apiMock.post).toHaveBeenCalledWith(
      "/api/v1/users/me/federation-links/start",
      expect.objectContaining({ federation_config_id: CONFIG, current_password: "pw" }),
    );

    await federationLinksService.complete("s", "c", {
      callback_config_id: CONFIG,
      iss: "https://idp.example",
    });
    expect(apiMock.post).toHaveBeenCalledWith(
      "/api/v1/users/me/federation-links/complete",
      { state: "s", code: "c", callback_config_id: CONFIG, iss: "https://idp.example" },
    );

    // U-bundle review L3: the unlink carries the current password.
    await federationLinksService.unlink("l1", { current_password: "pw" });
    expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/me/federation-links/l1", {
      data: { current_password: "pw" },
    });

    await federationLinksService.invite("u1", CONFIG);
    expect(apiMock.post).toHaveBeenCalledWith(
      "/api/v1/users/u1/federation-link-invitations",
      { federation_config_id: CONFIG },
    );
  });
});

describe("pending link record", () => {
  it("is returned only for the state it was stored for, and only once", () => {
    rememberPendingLink({ state: "the-state", providerName: "Okta" });
    expect(takePendingLink("another-state")).toBeNull();
    expect(takePendingLink("the-state")).toEqual({ state: "the-state", providerName: "Okta" });
    expect(takePendingLink("the-state")).toBeNull();
  });

  it("is never returned for an arrival without a state", () => {
    rememberPendingLink({ state: "the-state", providerName: "Okta" });
    expect(takePendingLink(null)).toBeNull();
  });
});

describe("invitation record", () => {
  it("accepts only a provider UUID and a 64-hex token", () => {
    expect(parseInvitation(CONFIG, TOKEN)).toEqual({ federationConfigId: CONFIG, token: TOKEN });
    expect(parseInvitation("not-a-uuid", TOKEN)).toBeNull();
    expect(parseInvitation(CONFIG, "short")).toBeNull();
    expect(parseInvitation(CONFIG, null)).toBeNull();
  });

  it("survives until cleared and is re-validated when read", () => {
    rememberInvitation({ federationConfigId: CONFIG, token: TOKEN });
    expect(peekInvitation()).toEqual({ federationConfigId: CONFIG, token: TOKEN });
    expect(peekInvitation()).not.toBeNull();
    clearInvitation();
    expect(peekInvitation()).toBeNull();

    sessionStorage.setItem(
      "axiam.federationLink.invitation",
      JSON.stringify({ federationConfigId: CONFIG, token: "<script>" }),
    );
    expect(peekInvitation()).toBeNull();
  });
});
