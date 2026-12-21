import { describe, it, expect, beforeEach } from "vitest";
import { screen } from "@testing-library/react";

import { LinkProviderInvitationPage } from "./LinkProviderInvitationPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { peekInvitation } from "@/services/federationLinks";

const CONFIG = "11111111-2222-4333-8444-555555555555";
const TOKEN = "b".repeat(64);

beforeEach(() => {
  sessionStorage.clear();
  window.history.replaceState(null, "", "/");
});

describe("LinkProviderInvitationPage", () => {
  it("keeps the invitation for this tab, strips it from the URL and points at the profile", () => {
    window.history.replaceState(null, "", `/link-provider?provider=${CONFIG}#invitation=${TOKEN}`);
    renderWithProviders(<LinkProviderInvitationPage />, {
      route: `/link-provider?provider=${CONFIG}`,
    });

    expect(peekInvitation()).toEqual({ federationConfigId: CONFIG, token: TOKEN });
    expect(window.location.hash).toBe("");
    expect(window.location.search).toBe("");
    expect(screen.getByRole("link", { name: /continue to your profile/i })).toHaveAttribute(
      "href",
      "/profile",
    );
  });

  it("refuses a link without a well-formed token", () => {
    window.history.replaceState(null, "", `/link-provider?provider=${CONFIG}#invitation=nope`);
    renderWithProviders(<LinkProviderInvitationPage />, {
      route: `/link-provider?provider=${CONFIG}`,
    });

    expect(peekInvitation()).toBeNull();
    expect(screen.getByRole("alert")).toHaveTextContent(/incomplete/i);
  });
});
