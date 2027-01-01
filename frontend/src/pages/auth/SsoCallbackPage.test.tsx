import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

const navigate = vi.fn();
vi.mock("react-router", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-router")>();
  return { ...actual, useNavigate: () => navigate };
});

const fetchCurrentUserMock = vi.fn();
vi.mock("@/lib/fetchCurrentUser", () => ({
  fetchCurrentUser: () => fetchCurrentUserMock(),
  withReachableTenantSelected: (u: unknown) => Promise.resolve(u),
}));

import { SsoCallbackPage } from "./SsoCallbackPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { rememberPendingSso } from "@/services/ssoLogin";
import { rememberPendingLink, rememberPendingStepUp } from "@/services/federationLinks";
import { useAuthStore } from "@/stores/auth";

const hydratedUser = {
  id: "u1",
  username: "ada",
  email: "ada@example.com",
  permissions: [],
  tenant_id: "t1",
};

beforeEach(() => {
  vi.clearAllMocks();
  sessionStorage.clear();
  useAuthStore.getState().clearAuth();
  fetchCurrentUserMock.mockResolvedValue(hydratedUser);
  apiMock.post.mockResolvedValue(
    res({
      user_id: "u1",
      session_id: "s1",
      expires_in: 900,
      redirect_uri: "https://spa.example/auth/sso/callback",
    }),
  );
});

describe("SsoCallbackPage", () => {
  it("completes an OIDC return by posting code and state same-origin", async () => {
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=the-code&state=the-state",
    });

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/oidc/callback",
        { state: "the-state", code: "the-code" },
      ),
    );
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
    );
  });

  /**
   * The redirect itself says nothing about how AXIAM authenticated the
   * provider, so which completion endpoint verifies it is the one thing the SPA
   * has to remember across the navigation.
   */
  it("completes an OAuth2 return at the OAuth2 endpoint", async () => {
    rememberPendingSso({ protocol: "OAuth2", displayName: "GitHub" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=s",
    });

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/oauth2/callback",
        { state: "s", code: "c" },
      ),
    );
  });

  /**
   * T-65: the server tells one provider's answer from another's by the path the
   * browser came back to and by `iss`. The page passes on what it was given.
   */
  it.each([
    ["sign-in", "OidcConnect", "/api/v1/auth/federation/oidc/callback"],
    ["OAuth2 sign-in", "OAuth2", "/api/v1/auth/federation/oauth2/callback"],
    ["link", "link", "/api/v1/users/me/federation-links/complete"],
    ["step-up", "step-up", "/api/v1/users/me/federation-links/step-up/complete"],
  ])("says which provider answered a %s", async (_, flow, endpoint) => {
    apiMock.get.mockResolvedValue(res({ links: [], providers: [] }));
    if (flow === "link") rememberPendingLink({ state: "s", providerName: "Okta" });
    else if (flow === "step-up") {
      rememberPendingStepUp({
        state: "s",
        proofLinkId: "l1",
        action: { kind: "unlink", linkId: "l2" },
      });
    } else {
      rememberPendingSso({
        protocol: flow === "OAuth2" ? "OAuth2" : "OidcConnect",
        displayName: "Okta",
      });
    }
    renderWithProviders(
      <Routes>
        <Route path="/auth/sso/callback/:configId" element={<SsoCallbackPage />} />
      </Routes>,
      { route: "/auth/sso/callback/cfg-1?code=c&state=s&iss=https%3A%2F%2Fidp.example" },
    );
    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(endpoint, {
        state: "s",
        code: "c",
        callback_config_id: "cfg-1",
        iss: "https://idp.example",
      }),
    );
  });

  it("explains an answer that came from another provider", async () => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Apple" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?error=provider_mismatch&state=s",
    });
    expect(
      await screen.findByText(/This answer did not come from Apple, so it was not used/),
    ).toBeInTheDocument();
  });

  /**
   * SAML and Apple return cross-site, so the server could not set the session
   * cookies and redirected here with a single-use code instead. Exchanging it
   * same-origin is the whole point of this route.
   */
  it("exchanges a handoff code for the session", async () => {
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?axiam_handoff=one-time-code",
    });

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/handoff",
        { code: "one-time-code" },
      ),
    );
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
    );
  });

  it("strips the credential from the address bar before completing", async () => {
    const replaceState = vi.spyOn(window.history, "replaceState");
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?axiam_handoff=one-time-code",
    });
    await vi.waitFor(() => expect(replaceState).toHaveBeenCalled());
    replaceState.mockRestore();
  });

  /**
   * A cancelled sign-in, an expired state and a misconfigured client need three
   * different next actions, so they get three different sentences. "Sign-in
   * failed" is the outcome this route exists to avoid.
   */
  it.each([
    ["access_denied", /cancelled/i],
    ["login_required", /sign in there first/i],
    ["temporarily_unavailable", /try again shortly/i],
    ["invalid_client", /not configured correctly/i],
  ])("explains the %s error rather than failing blankly", async (code, re) => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: `/auth/sso/callback?error=${code}`,
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(re);
    // A provider that refused is not a completion to attempt.
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("names the provider in the error, when it knows it", async () => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?error=access_denied",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("Okta");
  });

  it("reports an expired or reused sign-in as such", async () => {
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 401, data: {} },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=s",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /expired or was already used/i,
    );
  });

  /**
   * U-2a — a provider-verified email that already belongs to an unlinked local
   * account answers 409. It must not read as a generic failure or an expiry.
   */
  it("explains an existing unlinked account instead of a generic error", async () => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Google" });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 409, data: { error: "conflict", message: "x" } },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=s",
    });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/not linked to Google/);
    expect(alert).toHaveTextContent(/Sign in with your password/);
    expect(alert).toHaveTextContent(/ask your administrator/);
  });

  /**
   * The server's own reason wins on a 401 where it has one: "verify your email
   * at GitHub" and "start again" are not the same instruction.
   */
  it("prefers the server's reason over the generic expiry message", async () => {
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 401,
        data: {
          message:
            "the identity provider returned no verified email address",
        },
      },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=s",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /no verified email address/i,
    );
  });

  it("refuses an arrival carrying nothing usable", async () => {
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback" });
    expect(await screen.findByRole("alert")).toHaveTextContent(/incomplete/i);
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  /**
   * Every credential this route consumes is single-use, and React's
   * development StrictMode mounts effects twice — a second attempt would always
   * fail, and would report *that* failure to a user whose sign-in worked.
   */
  it("attempts the exchange exactly once", async () => {
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?axiam_handoff=one-time-code",
    });
    await vi.waitFor(() => expect(apiMock.post).toHaveBeenCalledTimes(1));
    // Give a second effect run a chance to fire before asserting it did not.
    await new Promise((r) => setTimeout(r, 20));
    expect(apiMock.post).toHaveBeenCalledTimes(1);
  });
});

/**
 * #832 (F4-W3-01) — a federated sign-in started from a login hop returns to
 * the relying party, and a failed one leads back to that hop without `idp`.
 */
describe("SsoCallbackPage — the login hop", () => {
  const RETURN_TO = "/oauth2/authorize?client_id=rp&response_type=code&state=xyz";
  const IDP = "11111111-1111-4111-8111-111111111111";
  let assign: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    assign = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({
      ...window.location,
      pathname: "/auth/sso/callback",
      origin: "https://spa.example",
      assign,
    } as unknown as Location);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const rememberHop = (protocol: "OidcConnect" | "OAuth2" | "Saml" = "OidcConnect") =>
    rememberPendingSso({
      protocol,
      displayName: "Okta",
      state: "s",
      hop: { returnTo: RETURN_TO, acr: "urn:axiam:acr:mfa", loginHint: "ada" },
    });

  it.each([
    ["an OIDC redirect", "OidcConnect", "?code=c&state=s", "/api/v1/auth/federation/oidc/callback"],
    ["an OAuth2 redirect", "OAuth2", "?code=c&state=s", "/api/v1/auth/federation/oauth2/callback"],
    ["a SAML/Apple handoff code", "Saml", "?axiam_handoff=one-time&state=s", "/api/v1/auth/federation/handoff"],
  ] as const)("resumes the hop after %s", async (_label, protocol, query, endpoint) => {
    rememberHop(protocol);
    renderWithProviders(<SsoCallbackPage />, { route: `/auth/sso/callback${query}` });

    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith(RETURN_TO));
    expect(apiMock.post).toHaveBeenCalledWith(endpoint, expect.anything());
    expect(navigate).not.toHaveBeenCalled();
  });

  it("goes to the dashboard when the sign-in was not started from a hop", async () => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback?code=c&state=s" });
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
    );
    expect(assign).not.toHaveBeenCalled();
  });

  it("rejects a tampered stored return_to and goes to the dashboard", async () => {
    sessionStorage.setItem(
      "axiam.sso.pending",
      JSON.stringify({
        protocol: "OidcConnect",
        displayName: "Okta",
        hop: { returnTo: "https://evil.example/oauth2/authorize?x=1" },
      }),
    );
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback?code=c&state=s" });
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
    );
    expect(assign).not.toHaveBeenCalled();
  });

  it("goes to the dashboard when storage refuses to read", async () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback?code=c&state=s" });
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
    );
    expect(assign).not.toHaveBeenCalled();
  });

  /**
   * F4-W3-04: this link is the real path back from a failed leg, and the
   * reason there is no loop — it never carries `idp`, so the page it opens has
   * nothing to start.
   */
  it.each([
    ["a provider error", "?error=access_denied&state=s", false],
    ["a failed completion", "?code=c&state=s", true],
  ])("after %s, Back to sign in keeps return_to and drops idp", async (_label, query, rejects) => {
    if (rejects) {
      apiMock.post.mockRejectedValue({ isAxiosError: true, response: { status: 401, data: {} } });
    }
    rememberHop();
    renderWithProviders(<SsoCallbackPage />, { route: `/auth/sso/callback${query}` });

    await screen.findByRole("alert");
    const link = screen.getByRole("link", { name: "Back to sign in" });
    const url = new URL(link.getAttribute("href") ?? "", "https://spa.example");
    expect(url.pathname).toBe("/login");
    expect(url.searchParams.get("return_to")).toBe(RETURN_TO);
    expect(url.searchParams.get("acr")).toBe("urn:axiam:acr:mfa");
    expect(url.searchParams.get("login_hint")).toBe("ada");
    expect(url.searchParams.has("idp")).toBe(false);
    expect(url.searchParams.has("reauth")).toBe(false);
    expect(link.getAttribute("href")).not.toContain(IDP);
    expect(assign).not.toHaveBeenCalled();
  });

  /**
   * #835 (D-N29, F4-W3-16) — the hop is bound to the start that stored it. A
   * callback that is not that sign-in's — a login CSRF driven into this tab,
   * or a stale callback — completes as an ordinary sign-in and never resumes
   * (or re-offers) a hop the person left behind. The record is cleared either
   * way.
   */
  it.each([
    ["an OIDC redirect with another state", "OidcConnect", "?code=c&state=other"],
    ["an OIDC redirect with no state", "OidcConnect", "?code=c"],
    ["an OAuth2 redirect with another state", "OAuth2", "?code=c&state=other"],
    ["a handoff code with another state", "Saml", "?axiam_handoff=one-time&state=other"],
    ["a handoff code with no state", "Saml", "?axiam_handoff=one-time"],
  ] as const)("does not resume the hop after %s, and clears the record", async (_label, protocol, query) => {
    rememberHop(protocol);
    renderWithProviders(<SsoCallbackPage />, { route: `/auth/sso/callback${query}` });
    if (query === "?code=c") {
      // `?code=` with no `state` is an incomplete link, refused before any
      // completion is attempted — and its link offers no hop either.
      await screen.findByRole("alert");
      expect(screen.getByRole("link", { name: "Back to sign in" })).toHaveAttribute("href", "/login");
    } else {
      // The sign-in itself completes; only the hop is withheld.
      await vi.waitFor(() =>
        expect(navigate).toHaveBeenCalledWith("/dashboard", { replace: true }),
      );
    }
    expect(assign).not.toHaveBeenCalled();
    expect(sessionStorage.getItem("axiam.sso.pending")).toBeNull();
  });

  it("clears the record when the callback matches, too", async () => {
    rememberHop();
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback?code=c&state=s" });
    await vi.waitFor(() => expect(assign).toHaveBeenCalledWith(RETURN_TO));
    expect(sessionStorage.getItem("axiam.sso.pending")).toBeNull();
  });

  it.each([
    ["another state", "?error=access_denied&state=other"],
    ["no state", "?error=access_denied"],
  ])("links to a bare /login after a failure carrying %s", async (_label, query) => {
    rememberHop();
    renderWithProviders(<SsoCallbackPage />, { route: `/auth/sso/callback${query}` });
    await screen.findByRole("alert");
    expect(screen.getByRole("link", { name: "Back to sign in" })).toHaveAttribute(
      "href",
      "/login",
    );
    expect(sessionStorage.getItem("axiam.sso.pending")).toBeNull();
  });

  it("links to a bare /login after a failure with no hop", async () => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, { route: "/auth/sso/callback?error=access_denied" });
    await screen.findByRole("alert");
    expect(screen.getByRole("link", { name: "Back to sign in" })).toHaveAttribute(
      "href",
      "/login",
    );
  });

  /**
   * U-2b — a link started from Profile returns to this same route. Only the
   * arrival carrying the state that link stored completes it, at the link
   * endpoint, and lands back on the profile.
   */
  it("completes a profile link at the link endpoint and returns to the profile", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    apiMock.post.mockResolvedValue(
      res({
        link: {
          id: "l1",
          federation_config_id: "c1",
          provider_name: "Okta",
          provider_kind: "generic",
          external_email: "ada@okta.example",
          external_account: "ada@okta.example",
          created_at: "2026-12-19T00:00:00Z",
        },
        already_linked: false,
      }),
    );
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=link-state",
    });

    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/users/me/federation-links/complete",
        { state: "link-state", code: "c" },
      ),
    );
    // U-bundle review M2: the profile is told WHICH provider account was
    // linked, so the person can see it is theirs before reading "linked".
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/profile", {
        replace: true,
        state: {
          linkedProvider: "Okta",
          linkedAccount: "ada@okta.example",
          alreadyLinked: false,
        },
      }),
    );
    expect(fetchCurrentUserMock).not.toHaveBeenCalled();
  });

  it("treats an arrival with another state as a sign-in, not as the stored link", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=other",
    });
    await vi.waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/oidc/callback",
        { state: "other", code: "c" },
      ),
    );
    expect(apiMock.post).not.toHaveBeenCalledWith(
      "/api/v1/users/me/federation-links/complete",
      expect.anything(),
    );
  });

  it("explains a link completion refused for a managed account", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 403, data: { reason_code: "managed_by_provider", message: "x" } },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=link-state",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /organization manages your sign-in providers/,
    );
  });

  it("explains an identity already linked to another account", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 409, data: { error: "conflict", message: "x" } },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=link-state",
    });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/already linked to another account/);
    expect(screen.getByRole("link", { name: /back to your profile/i })).toHaveAttribute(
      "href",
      "/profile",
    );
  });

  it.each([
    ["consent_required", /sign in there first/],
    ["server_error", /Try again shortly/],
    ["invalid_scope", /not configured correctly/],
    ["weird_code", /refused the sign-in \(weird_code\)/],
  ])("maps the provider error %s to an actionable message", async (code, expected) => {
    rememberPendingSso({ protocol: "OidcConnect", displayName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: `/auth/sso/callback?error=${code}`,
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(expected);
  });

  it("says so when the sign-in succeeded but the account cannot be loaded", async () => {
    fetchCurrentUserMock.mockResolvedValue(null);
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=s",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not be loaded/);
    expect(navigate).not.toHaveBeenCalled();
  });

  it("reports a provider refusal on a profile link and offers the way back", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?error=access_denied&state=link-state",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(/Okta was cancelled/);
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(screen.getByRole("link", { name: /back to your profile/i })).toBeInTheDocument();
  });

  it("refuses a profile-link arrival with no code", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?state=link-state",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(/link response is incomplete/);
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("explains an expired or foreign profile-link state", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 401, data: {} },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=link-state",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /expired, was already used, or was started by another session/,
    );
  });

  it("falls back to a generic message when linking fails otherwise", async () => {
    rememberPendingLink({ state: "link-state", providerName: "Okta" });
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 500, data: {} },
    });
    renderWithProviders(<SsoCallbackPage />, {
      route: "/auth/sso/callback?code=c&state=link-state",
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(/Could not link Okta/);
  });
});
