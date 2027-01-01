/**
 * **W7 — the OpenID Connect consent screen** (`claude_dev/basic-op-gap-plan.md`
 * §4.8, the SPA half of T8.2).
 *
 * What this file asserts is the ceremony, not the release: whether a claim
 * actually reaches a relying party is decided four gates later, at UserInfo,
 * and is tested against a real server in
 * `crates/axiam-api-rest/tests/oauth2_sensitive_scopes_test.rs`. Here the
 * questions are narrower and all of them are about the person in front of the
 * page — is she told which relying party is asking, in her own language, what
 * it wants, and can she say no.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { apiMock } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { ConsentPage } from "./ConsentPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { LOCALES, MESSAGES, type Locale } from "@/i18n";

const RETURN_TO =
  "/oauth2/authorize?response_type=code&client_id=oa_shop&scope=openid+address+phone";

/** Where the page navigates. `window.location.assign` is stubbed per test. */
let assigned: string[] = [];

beforeEach(() => {
  vi.clearAllMocks();
  assigned = [];
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { assign: (url: string) => assigned.push(url) },
  });
  document.documentElement.removeAttribute("lang");
});

afterEach(() => {
  document.documentElement.removeAttribute("lang");
});

function renderConsent(query = `?return_to=${encodeURIComponent(RETURN_TO)}`) {
  return renderWithProviders(<ConsentPage />, { route: `/consent${query}` });
}

describe("the consent question", () => {
  /**
   * The relying party is named. Consent under Art. 4(11) is "specific" and
   * "informed", and a page that asked "share your details?" without saying
   * with whom would be neither.
   */
  it("names the relying party and both categories of data", () => {
    renderConsent();
    const m = MESSAGES.en;
    expect(
      screen.getByRole("heading", { name: m.consentHeading }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(m.consentIntro.replace("{client}", "oa_shop")),
    ).toBeInTheDocument();
    expect(screen.getByText(m.consentAddress)).toBeInTheDocument();
    expect(screen.getByText(m.consentPhone)).toBeInTheDocument();
  });

  /**
   * Only what was asked for is shown. A page listing both categories when the
   * request named one would be asking for consent to something nobody
   * requested, and recording it.
   */
  it("shows only the scopes the request asked for", () => {
    renderConsent(
      `?return_to=${encodeURIComponent(
        "/oauth2/authorize?client_id=oa_shop&scope=openid+phone",
      )}`,
    );
    expect(screen.getByText(MESSAGES.en.consentPhone)).toBeInTheDocument();
    expect(screen.queryByText(MESSAGES.en.consentAddress)).toBeNull();
  });

  /** Art. 7(3) has to be visible at the moment of consent, not only after. */
  it("says the consent can be withdrawn", () => {
    renderConsent();
    expect(
      screen.getByText(MESSAGES.en.consentWithdrawNote),
    ).toBeInTheDocument();
  });

  /**
   * The page renders in every shipped language, from the same catalogue the
   * sign-in page uses — a consent screen a person cannot read is not informed
   * consent.
   */
  it.each(LOCALES)("renders in %s", (locale: Locale) => {
    renderConsent(
      `?ui_locale=${locale}&return_to=${encodeURIComponent(RETURN_TO)}`,
    );
    const m = MESSAGES[locale];
    expect(
      screen.getByRole("heading", { name: m.consentHeading }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: m.consentAllowAction }),
    ).toBeInTheDocument();
    expect(document.documentElement.lang).toBe(locale);
  });
});

describe("answering", () => {
  it("offers both answers as the project's buttons", () => {
    renderConsent();
    for (const name of [MESSAGES.en.consentAllowAction, MESSAGES.en.consentDenyAction]) {
      expect(screen.getByRole("button", { name })).toHaveClass("inline-flex", "rounded-md", "h-10");
    }
  });

  /** Allow records the consent, then resumes the authorization request. */
  it("records the consent and returns to the authorization request", async () => {
    apiMock.post.mockResolvedValueOnce({ data: { consent_type: "x", version: "y" } });
    renderConsent();

    await userEvent.click(
      screen.getByRole("button", { name: MESSAGES.en.consentAllowAction }),
    );

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/account/consents/oidc-scopes",
        { client_id: "oa_shop", scopes: ["address", "phone"] },
      ),
    );
    await waitFor(() => expect(assigned).toEqual([RETURN_TO]));
  });

  /**
   * Declining is not a dead end and needs no knowledge of redirect URIs: the
   * browser goes back to the same authorization request, and the server's
   * return-leg rule turns "asked once, still no consent" into `access_denied`
   * for the relying party. So this button records nothing and navigates.
   */
  it("declining records nothing and still returns to the request", async () => {
    renderConsent();

    await userEvent.click(
      screen.getByRole("button", { name: MESSAGES.en.consentDenyAction }),
    );

    expect(apiMock.post).not.toHaveBeenCalled();
    expect(assigned).toEqual([RETURN_TO]);
  });

  /**
   * A failure to record must **not** resume. Returning now would produce
   * `access_denied` — the answer for somebody who declined — and this person
   * did not decline.
   */
  it("does not resume when the consent could not be recorded", async () => {
    apiMock.post.mockRejectedValueOnce(new Error("nope"));
    renderConsent();

    await userEvent.click(
      screen.getByRole("button", { name: MESSAGES.en.consentAllowAction }),
    );

    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        MESSAGES.en.consentFailed,
      ),
    );
    expect(assigned).toEqual([]);
  });
});

/**
 * N5 (S2 review). A client that registered itself (DCR, or a client metadata
 * URL) needs the user's consent whatever it asks for. The page used to say
 * there was nothing to decide, so no such client could finish a sign-in.
 */
describe("a client that registered itself", () => {
  const consentFor = (clientId: string, scope: string, locale = "en") => {
    const returnTo = `/oauth2/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&scope=${encodeURIComponent(scope)}`;
    renderConsent(
      `?ui_locale=${locale}&return_to=${encodeURIComponent(returnTo)}`,
    );
    return returnTo;
  };

  it.each(LOCALES)(
    "names the client, every scope and who vouches for it, in %s",
    (locale: Locale) => {
      consentFor("https://app.example/client.json", "openid profile email roles mcp:read", locale);
      const m = MESSAGES[locale];
      expect(
        screen.getByRole("heading", { name: m.consentClientHeading }),
      ).toBeInTheDocument();
      expect(
        screen.getByText("https://app.example/client.json"),
      ).toBeInTheDocument();
      expect(screen.getByText(m.consentClientUnverified)).toBeInTheDocument();
      // M-8: the listed scopes do not bound what the client can do here.
      expect(screen.getByText(m.consentClientReach)).toBeInTheDocument();
      expect(
        screen.getAllByRole("listitem").map((li) => li.textContent),
      ).toEqual([
        m.consentScopeOpenid,
        m.consentScopeProfile,
        m.consentScopeEmail,
        m.consentScopeRoles,
        m.consentScopeOther.replace("{scope}", "mcp:read"),
      ]);
    },
  );

  /** The whole set, because the server names its record by it. */
  it("records the whole scope set and resumes", async () => {
    apiMock.post.mockResolvedValueOnce({ data: {} });
    const returnTo = consentFor("oa_mcp", "openid profile mcp:read");

    await userEvent.click(
      screen.getByRole("button", { name: MESSAGES.en.consentAllowAction }),
    );

    await waitFor(() => expect(assigned).toEqual([returnTo]));
    expect(apiMock.post).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-scopes",
      { client_id: "oa_mcp", scopes: ["openid", "profile", "mcp:read"] },
    );
  });

  it("declining records nothing and returns to the request", async () => {
    const returnTo = consentFor("oa_mcp", "openid");
    await userEvent.click(
      screen.getByRole("button", { name: MESSAGES.en.consentDenyAction }),
    );
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(assigned).toEqual([returnTo]);
  });

  it("says so when the client asks for no scope", () => {
    consentFor("oa_mcp", "");
    expect(
      screen.getByText(MESSAGES.en.consentClientNoScopes),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: MESSAGES.en.consentAllowAction }),
    ).toBeInTheDocument();
  });

  /**
   * The client chose its identifier and its scopes. They are text: no link, no
   * markup, no replacement pattern, and no way to run into the page's words.
   */
  it("treats the client id and the scopes as text", () => {
    const hostile = "https://app.example/<b>$&{scope}</b>";
    consentFor(hostile, "openid <img/>$&");
    expect(screen.getByText(hostile).tagName).toBe("BDI");
    expect(
      screen.getByText(
        MESSAGES.en.consentScopeOther.replace("{scope}", () => "<img/>$&"),
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.queryByRole("img")).toBeNull();
  });
});

/** #1114. What the server, not the URL, says about the client asking. */
describe("who is asking", () => {
  const request = (extra = "") =>
    `?return_to=${encodeURIComponent(
      `/oauth2/authorize?response_type=code&client_id=oa_mcp&scope=openid${extra}`,
    )}`;
  const redirect = "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
  const answer = (over: Record<string, unknown> = {}) =>
    apiMock.get.mockResolvedValue({
      data: {
        client_id: "oa_mcp",
        name: "Shop",
        redirect_origins: ["https://app.example"],
        verified: false,
        ...over,
      },
    });
  const m = MESSAGES.en;

  it("shows the name and origin, and says nobody checked an unverified name", async () => {
    answer();
    renderConsent(request(redirect));

    expect((await screen.findByText("Shop")).tagName).toBe("BDI");
    expect(screen.getByText("https://app.example")).toBeInTheDocument();
    expect(screen.getByText("oa_mcp")).toBeInTheDocument();
    expect(screen.getByText(m.consentNameUnchecked)).toBeInTheDocument();
    expect(screen.getByText(m.consentClientUnverified)).toBeInTheDocument();
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-client",
      { params: { client_id: "oa_mcp", redirect_uri: "https://app.example/cb" } },
    );
  });

  it("gives no warning for a client an administrator registered", async () => {
    answer({ verified: true });
    renderConsent(
      `?return_to=${encodeURIComponent("/oauth2/authorize?client_id=oa_mcp&scope=openid+phone")}`,
    );

    expect(await screen.findByText("Shop")).toBeInTheDocument();
    expect(screen.queryByText(m.consentNameUnchecked)).toBeNull();
    expect(screen.queryByText(m.consentClientUnverified)).toBeNull();
    expect(screen.queryByText(m.consentNameUnavailable)).toBeNull();
  });

  it("lists every registered origin when the server cannot pick one", async () => {
    answer({ redirect_origins: ["https://app.example", "http://127.0.0.1"] });
    renderConsent(request("&request_uri=urn%3Ax"));

    expect(await screen.findByText("https://app.example")).toBeInTheDocument();
    expect(screen.getByText("http://127.0.0.1")).toBeInTheDocument();
    expect(screen.getByText(m.consentReturnsToOneOf)).toBeInTheDocument();
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-client",
      { params: { client_id: "oa_mcp" } },
    );
  });

  it("names no address of the URL beside a request_uri, and Allow waits for the lookup", async () => {
    let arrive: (value: unknown) => void = () => {};
    apiMock.get.mockReturnValue(new Promise((resolve) => (arrive = resolve)));
    renderConsent(request(`${redirect}&request_uri=urn%3Ax`));

    const allow = screen.getByRole("button", { name: m.consentAllowAction });
    expect(allow).toBeDisabled();
    expect(
      screen.getByRole("button", { name: m.consentDenyAction }),
    ).toBeEnabled();

    arrive({
      data: {
        client_id: "oa_mcp",
        name: "Shop",
        redirect_origins: ["https://app.example", "https://other.example"],
        verified: false,
      },
    });
    expect(await screen.findByText("https://other.example")).toBeInTheDocument();
    expect(allow).toBeEnabled();
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-client",
      { params: { client_id: "oa_mcp" } },
    );
  });

  it("still asks, with the id and no claim of verification, when the lookup fails", async () => {
    apiMock.get.mockRejectedValue(new Error("nope"));
    renderConsent(request(redirect));

    expect(await screen.findByText(m.consentNameUnavailable)).toBeInTheDocument();
    expect(screen.getByText("oa_mcp")).toBeInTheDocument();
    expect(screen.getByText(m.consentClientUnverified)).toBeInTheDocument();
    // The value from the URL is not shown as where the sign-in returns to.
    expect(screen.queryByText(/app\.example/)).toBeNull();
    expect(
      screen.getByRole("button", { name: m.consentAllowAction }),
    ).toBeEnabled();
  });

  it("strips direction and control characters from the name and bounds it", async () => {
    answer({ name: `Ba\u202enk\u2066\n\u200b<img src=x>${"y".repeat(300)}` });
    renderConsent(request(redirect));

    const shown = `Bank<img src=x>${"y".repeat(85)}…`;
    expect((await screen.findByText(shown)).tagName).toBe("BDI");
    expect(screen.queryByRole("img")).toBeNull();
  });
});

describe("nothing to decide", () => {
  /**
   * An off-origin `return_to` never becomes a consent question. Otherwise the
   * page would render an attacker's `client_id` beside this deployment's own
   * branding, and offer a button that navigates off-site.
   */
  it.each([
    ["no return_to", ""],
    [
      "an off-origin return_to",
      `?return_to=${encodeURIComponent("https://evil.example/oauth2/authorize?client_id=x&scope=phone")}`,
    ],
    [
      "a request naming no client",
      `?return_to=${encodeURIComponent("/oauth2/authorize?scope=openid")}`,
    ],
  ])("says so for %s", (_name, query) => {
    renderConsent(query);
    expect(screen.getByText(MESSAGES.en.consentNothingToDo)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: MESSAGES.en.consentAllowAction }),
    ).toBeNull();
  });
});

describe("a request that names a resource", () => {
  /** N-044: the consent names its target, and records it. */
  it("shows the target and records it with the answer", async () => {
    apiMock.post.mockResolvedValueOnce({ data: {} });
    const returnTo =
      "/oauth2/authorize?client_id=oa_mcp&scope=openid&resource=https%3A%2F%2Fmcp.example.com%2Fmcp";
    renderConsent(`?return_to=${encodeURIComponent(returnTo)}`);

    expect(screen.getByText(MESSAGES.en.consentResource)).toBeInTheDocument();
    expect(screen.getByText("https://mcp.example.com/mcp")).toBeInTheDocument();
    expect(screen.queryByText(MESSAGES.en.consentClientReach)).toBeNull();
    const allow = screen.getByRole("button", {
      name: MESSAGES.en.consentAllowAction,
    });
    await waitFor(() => expect(allow).toBeEnabled());
    await userEvent.click(allow);

    await waitFor(() => expect(assigned).toEqual([returnTo]));
    expect(apiMock.post).toHaveBeenCalledWith(
      "/api/v1/account/consents/oidc-scopes",
      {
        client_id: "oa_mcp",
        scopes: ["openid"],
        resource: "https://mcp.example.com/mcp",
      },
    );
  });
});
