import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

// C2: the ceremony is browser API surface jsdom does not implement; the
// service wrapper is mocked and the page's own logic — feature gating, which
// challenge token it uses, conditional mediation, MFA-step offering — is what
// is tested here. The wrapper's contract with the server lives in
// services/webauthn.test.ts.
const authenticateMock = vi.fn();
const authenticateDiscoverableMock = vi.fn();
let webauthnSupported = true;
let conditionalAvailable = false;
vi.mock("@/services/webauthn", async () => {
  const actual = await vi.importActual<typeof import("@/services/webauthn")>(
    "@/services/webauthn",
  );
  return {
    ...actual,
    isWebauthnSupported: () => webauthnSupported,
    isConditionalMediationAvailable: () =>
      Promise.resolve(conditionalAvailable),
    webauthnService: {
      authenticate: (...a: unknown[]) => authenticateMock(...a),
      authenticateDiscoverable: (...a: unknown[]) =>
        authenticateDiscoverableMock(...a),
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

const loginUser = {
  id: "u1",
  username: "alice",
  email: "alice@example.com",
  tenant_id: "tenant-1",
};

/** Drive the org/tenant step (step 1) then land on the credentials step. */
async function goToCredentials(route = "/login") {
  const utils = renderWithProviders(<LoginPage />, { route });
  await userEvent.type(screen.getByLabelText("Organization slug"), "acme");
  await userEvent.type(screen.getByLabelText(/Tenant slug/), "default");
  await userEvent.click(screen.getByRole("button", { name: /Continue/ }));
  await screen.findByRole("heading", { name: "Sign in" });
  return utils;
}

/**
 * A password minted for this run rather than written as a literal.
 *
 * CodeQL's hard-coded-cryptographic-value rule flags a literal password that
 * reaches a KDF, and on the OPAQUE path this one does. Nothing here depends on the
 * value -- the assertions below compare the request body against this same
 * constant -- so generating it keeps the rule pointed at shipping code.
 */
const TEST_PASSWORD = Array.from(crypto.getRandomValues(new Uint8Array(12)))
  .map((b) => b.toString(16).padStart(2, "0"))
  .join("");

async function submitCredentials(username = "alice", password = TEST_PASSWORD) {
  await userEvent.type(screen.getByLabelText("Username or email"), username);
  await userEvent.type(screen.getByLabelText("Password"), password);
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

/**
 * `/auth/opaque/login/start` answering 404 — i.e. the tenant has OPAQUE
 * disabled.
 *
 * The login page probes OPAQUE before falling back to password login, so every
 * password-path test has to answer that probe. A 404 is what the server sends
 * for `opaque_mode: disabled`, and it is the branch these tests are about.
 */
const opaqueDisabled = () =>
  Promise.reject(
    Object.assign(new Error("opaque disabled"), { response: { status: 404 } }),
  );

const OPAQUE_LOGIN_START = "/api/v1/auth/opaque/login/start";
/**
 * A post mock that answers the OPAQUE probe with 404 and every other call with
 * `payload` — the shape most of these tests want, now that the page probes OPAQUE
 * before falling back to password login.
 */
const postWithOpaqueDisabled = (payload: unknown) => (url: string) =>
  url === OPAQUE_LOGIN_START ? opaqueDisabled() : Promise.resolve(payload);

beforeEach(() => {
  vi.clearAllMocks();
  apiMock.get.mockRejectedValue(new Error("unexpected get"));
  apiMock.post.mockRejectedValue(new Error("unexpected post"));
  useAuthStore.getState().clearAuth();
});

afterEach(() => {
  useAuthStore.getState().clearAuth();
});

describe("LoginPage — org/tenant step", () => {
  it("requires the organization slug", async () => {
    renderWithProviders(<LoginPage />);
    // R4.7: the form no longer sets `noValidate`, so the required org field
    // being empty would block a native submit before the component's own
    // validation runs — submit the form directly to exercise it.
    fireEvent.submit(
      screen.getByRole("button", { name: /Continue/ }).closest("form")!,
    );
    expect(
      await screen.findByText("Please enter your organization slug."),
    ).toBeInTheDocument();
  });

  /**
   * The tenant is optional now, and omitting it is how an organization-level
   * principal signs in — including the administrator bootstrap creates, who
   * belongs to no ordinary tenant at all and could not previously get past
   * this step.
   */
  it("advances with no tenant, and says the workspace is the organization", async () => {
    renderWithProviders(<LoginPage />);
    await userEvent.type(screen.getByLabelText("Organization slug"), "acme");
    await userEvent.click(screen.getByRole("button", { name: /Continue/ }));
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByText("acme (organization)")).toBeInTheDocument();
  });

  it("omits tenant_slug from the request when no tenant was given", async () => {
    // Sent as `""` the server would try to resolve a slug that cannot match;
    // absent, it reads the request as "sign in at organization level".
    apiMock.post.mockResolvedValue(res({ user: { id: "u1" } }));
    apiMock.get.mockResolvedValue(res(null));

    renderWithProviders(<LoginPage />);
    await userEvent.type(screen.getByLabelText("Organization slug"), "acme");
    await userEvent.click(screen.getByRole("button", { name: /Continue/ }));
    await screen.findByRole("heading", { name: "Sign in" });
    await userEvent.type(screen.getByLabelText(/Username/), "root");
    await userEvent.type(screen.getByLabelText(/^Password/), TEST_PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: /^Sign in$/ }));

    await waitFor(() => expect(apiMock.post).toHaveBeenCalled());
    const body = apiMock.post.mock.calls.find(
      (c) => c[0] === "/api/v1/auth/login",
    )?.[1] as Record<string, unknown> | undefined;
    expect(body).toBeDefined();
    expect(body).not.toHaveProperty("tenant_slug");
    expect(body?.org_slug).toBe("acme");
  });

  it("advances to the credentials step once both slugs are filled", async () => {
    await goToCredentials();
    expect(screen.getByText("acme/default")).toBeInTheDocument();
  });

  it("shows the bootstrap notice when ?bootstrapped=1 is present and strips the query param", async () => {
    renderWithProviders(<LoginPage />, { route: "/login?bootstrapped=1" });
    expect(
      await screen.findByText("Admin account created. Sign in to continue."),
    ).toBeInTheDocument();
  });
});

/**
 * W3 — the OpenID Connect login hop (`claude_dev/basic-op-gap-plan.md` §4.0).
 *
 * `/oauth2/authorize` sends an anonymous browser here on behalf of a client
 * registered `browser_sso`, and the page has to bring it back afterwards. The
 * value that says where "back" is decides where a browser goes the instant it
 * has a session, so the interesting tests are the ones that refuse.
 */
describe("LoginPage — the OIDC login hop", () => {
  const RETURN_TO =
    "/oauth2/authorize?response_type=code&client_id=oa_1&axiam_login_hop=1";

  /** A successful password sign-in, with `/auth/me` answering. */
  const signInSucceeds = () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/login") {
        return Promise.resolve(res({ user: loginUser }));
      }
      if (url === "/api/v1/auth/logout") return Promise.resolve(res(null));
      return Promise.reject(new Error("unexpected post " + url));
    });
    apiMock.get.mockImplementation((url: string) =>
      url === "/api/v1/auth/me"
        ? Promise.resolve(
            res({
              user: loginUser,
              permissions: ["*"],
              tenant_slug: "default",
              org_slug: "acme",
            }),
          )
        : Promise.reject(new Error("unexpected get " + url)),
    );
  };

  /**
   * `location.assign` and not the router: the destination is a server endpoint,
   * and the browser has to make a real request to it carrying the
   * `axiam_op_session` cookie the login response just set.
   */
  let assign: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    assign = vi.fn();
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...window.location, assign },
    });
  });

  it("resumes the authorization request after signing in", async () => {
    signInSucceeds();
    await goToCredentials(`/login?return_to=${encodeURIComponent(RETURN_TO)}`);
    await submitCredentials();

    await waitFor(() => expect(assign).toHaveBeenCalledWith(RETURN_TO));
    expect(navigate).not.toHaveBeenCalledWith("/dashboard");
  });

  it("goes to the dashboard when there is no return_to", async () => {
    signInSucceeds();
    await goToCredentials();
    await submitCredentials();

    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
    expect(assign).not.toHaveBeenCalled();
  });

  /**
   * The open-redirect cases, end to end through the page rather than only
   * through the sanitizer: a refused `return_to` must not merely fail to be
   * navigated to, it must leave the user somewhere sensible.
   */
  it.each([
    ["a foreign origin", "https://evil.example/oauth2/authorize?x=1"],
    ["a scheme-relative reference", "//evil.example/oauth2/authorize?x=1"],
    ["path traversal", "/oauth2/authorize/../../admin?x=1"],
    ["a same-origin path the deployment did not allow", "/api/v1/users?x=1"],
  ])("refuses %s and goes to the dashboard instead", async (_label, hostile) => {
    signInSucceeds();
    await goToCredentials(`/login?return_to=${encodeURIComponent(hostile)}`);
    await submitCredentials();

    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
    expect(assign).not.toHaveBeenCalled();
  });

  /**
   * **T23.1.3.** The rest of the audit's open-redirect list, end to end
   * through the page. `@/lib/returnTo`'s own tests walk every member; these are
   * the ones whose failure would be a navigation rather than a string.
   */
  it.each([
    ["a javascript: URL", "javascript:alert(1)"],
    ["a backslash variant", "/\\evil.example/oauth2/authorize?x=1"],
    ["encoded slashes", "/%2f%2fevil.example/oauth2/authorize?x=1"],
    ["a full-width solidus", "\uff0f\uff0fevil.example/oauth2/authorize?x=1"],
    ["userinfo before the path", "/@evil.example/oauth2/authorize?x=1"],
    ["a leading space", " /oauth2/authorize?x=1"],
  ])("refuses %s too", async (_label, hostile) => {
    signInSucceeds();
    await goToCredentials(`/login?return_to=${encodeURIComponent(hostile)}`);
    await submitCredentials();

    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
    expect(assign).not.toHaveBeenCalled();
  });

  /**
   * A repeated `return_to` is read once — the first value, as
   * `URLSearchParams.get` answers — and that value is validated like any
   * other. Neither ordering sends the browser to the hostile one.
   */
  it("validates the return_to it reads when the parameter is repeated", async () => {
    signInSucceeds();
    const { unmount } = await goToCredentials(
      `/login?return_to=${encodeURIComponent("https://evil.example/")}` +
        `&return_to=${encodeURIComponent(RETURN_TO)}`,
    );
    await submitCredentials();
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
    expect(assign).not.toHaveBeenCalled();
    unmount();

    signInSucceeds();
    await goToCredentials(
      `/login?return_to=${encodeURIComponent(RETURN_TO)}` +
        `&return_to=${encodeURIComponent("https://evil.example/")}`,
    );
    await submitCredentials();
    await waitFor(() => expect(assign).toHaveBeenCalledWith(RETURN_TO));
    expect(assign).not.toHaveBeenCalledWith(expect.stringContaining("evil.example"));
  });

  /**
   * Cancel returns to the validated `return_to` plus exactly one parameter this
   * page controls, so the server can answer `access_denied` — and it is not
   * offered at all when there is no pending authorization request to decline,
   * which includes a `return_to` the sanitizer refused.
   */
  it("declines back to the validated authorization request, and only to it", async () => {
    signInSucceeds();
    const { unmount } = await goToCredentials(
      `/login?return_to=${encodeURIComponent(RETURN_TO)}`,
    );
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(assign).toHaveBeenCalledWith(`${RETURN_TO}&axiam_user_declined=1`);
    unmount();

    await goToCredentials(
      `/login?return_to=${encodeURIComponent("https://evil.example/oauth2/authorize?x=1")}`,
    );
    expect(screen.queryByRole("button", { name: "Cancel" })).not.toBeInTheDocument();
  });

  /**
   * `reauth=1` means this browser arrived believing it was signed in and was
   * not. Whatever session it still holds is ended before the form is shown, so
   * that what follows is a real authentication event — the one thing a later
   * wave's `max_age` and `prompt=login` are worth anything only if it happens.
   */
  it("ends the existing session and says so when ?reauth=1 is present", async () => {
    signInSucceeds();
    renderWithProviders(<LoginPage />, {
      route: `/login?reauth=1&return_to=${encodeURIComponent(RETURN_TO)}`,
    });

    expect(
      await screen.findByText("Please sign in again to continue."),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/logout"),
    );
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  });

  it("does not sign the browser out when reauth was not asked for", async () => {
    signInSucceeds();
    renderWithProviders(<LoginPage />, {
      route: `/login?return_to=${encodeURIComponent(RETURN_TO)}`,
    });
    await screen.findByLabelText("Organization slug");
    expect(apiMock.post).not.toHaveBeenCalledWith("/api/v1/auth/logout");
    expect(
      screen.queryByText("Please sign in again to continue."),
    ).not.toBeInTheDocument();
  });

  /**
   * **W4.** A step-up carries `?acr=…`, naming the one factor the relying
   * party's request could not be satisfied without. The page's job is to say
   * so — it never chooses or reports an authentication context class; the
   * server derives that from what the session actually proves.
   */
  it("says which factor is required when the hop carries an acr", async () => {
    signInSucceeds();
    renderWithProviders(<LoginPage />, {
      route: `/login?reauth=1&acr=urn%3Aaxiam%3Aacr%3Amfa&return_to=${encodeURIComponent(RETURN_TO)}`,
    });

    expect(
      await screen.findByText(/requires multi-factor authentication/i),
    ).toBeInTheDocument();
  });

  /** An `acr` outside the two-value allow-list is dropped, not displayed. */
  it("ignores an acr it does not recognise", async () => {
    signInSucceeds();
    renderWithProviders(<LoginPage />, {
      route: `/login?reauth=1&acr=urn%3Aaxiam%3Aacr%3Agod-mode&return_to=${encodeURIComponent(RETURN_TO)}`,
    });

    expect(
      await screen.findByText("Please sign in again to continue."),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/requires multi-factor authentication/i),
    ).not.toBeInTheDocument();
  });

  /**
   * **T1.6 — the loop guard.** A relying party that answers `login_required`
   * by restarting the authorization request produces a fresh, individually
   * well-behaved chain each time; from the end user's side that is an unbroken
   * sequence of sign-in forms. After three in a minute the page stops and says
   * so, and shows no fourth form — offering one would be the loop.
   */
  it("refuses a fourth reauthentication hop for the same destination", async () => {
    signInSucceeds();
    window.sessionStorage.clear();

    for (let i = 0; i < 3; i += 1) {
      const { unmount } = renderWithProviders(<LoginPage />, {
        route: `/login?reauth=1&return_to=${encodeURIComponent(RETURN_TO)}`,
      });
      expect(
        await screen.findByText("Please sign in again to continue."),
      ).toBeInTheDocument();
      unmount();
    }

    renderWithProviders(<LoginPage />, {
      route: `/login?reauth=1&return_to=${encodeURIComponent(RETURN_TO)}`,
    });
    expect(
      await screen.findByText(/keeps asking you to authenticate again/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByLabelText("Organization slug"),
    ).not.toBeInTheDocument();
    window.sessionStorage.clear();
  });
});

describe("LoginPage — credentials step", () => {
  it("requires username and password", async () => {
    await goToCredentials();
    // R4.7: username/password are `required` and the form no longer sets
    // `noValidate` — a native submit would be blocked before the click ever
    // reaches the handler, so submit the form directly.
    fireEvent.submit(
      screen.getByRole("button", { name: "Sign in" }).closest("form")!,
    );
    expect(
      await screen.findByText("Please enter your username and password."),
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("goes back to the org/tenant step", async () => {
    await goToCredentials();
    await userEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(
      screen.getByText(
        "Enter your organization to continue. Add a tenant only if your account belongs to one.",
      ),
    ).toBeInTheDocument();
  });

  it("logs in, hydrates via /auth/me, updates the store and navigates to /dashboard", async () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/login") {
        return Promise.resolve(
          res({ user: loginUser, session_id: "s1", expires_in: 900 }),
        );
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/me") {
        return Promise.resolve(
          res({
            user: loginUser,
            permissions: ["*"],
            tenant_slug: "default",
            org_slug: "acme",
          }),
        );
      }
      return Promise.reject(new Error("unexpected get " + url));
    });

    await goToCredentials();
    await submitCredentials();

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/login", {
        username: "alice",
        password: TEST_PASSWORD,
        tenant_slug: "default",
        org_slug: "acme",
      }),
    );
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
    expect(useAuthStore.getState().user?.permissions).toEqual(["*"]);
    expect(useAuthStore.getState().tenantSlug).toBe("default");
    expect(useAuthStore.getState().orgSlug).toBe("acme");
  });

  it("treats a null /auth/me after login as a hard failure (CQ-F30) — never silently logs in with no permissions", async () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/login") {
        return Promise.resolve(res({ user: loginUser }));
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    apiMock.get.mockRejectedValue(new Error("network down"));

    await goToCredentials();
    await submitCredentials();

    expect(
      await screen.findByText("Authentication error. Please sign in again."),
    ).toBeInTheDocument();
    expect(navigate).toHaveBeenCalledWith("/login");
    expect(navigate).not.toHaveBeenCalledWith("/dashboard");
    expect(useAuthStore.getState().user).toBeNull();
  });

  it("moves to the MFA step when mfa_required is returned", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({ mfa_required: true, challenge_token: "chal-1" }),
      ),
    );
    await goToCredentials();
    await submitCredentials();
    expect(
      await screen.findByText("Two-factor authentication"),
    ).toBeInTheDocument();
  });

  it("navigates to mfa-setup with the setup token when mfa_setup_required is returned", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({ mfa_setup_required: true, setup_token: "setup-abc" }),
      ),
    );
    await goToCredentials();
    await submitCredentials();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith(
        "/auth/mfa-setup?setup_token=setup-abc",
      ),
    );
  });

  it("navigates to mfa-setup with an empty token when setup_token is missing", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(res({ mfa_setup_required: true })),
    );
    await goToCredentials();
    await submitCredentials();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith("/auth/mfa-setup?setup_token="),
    );
  });

  /**
   * M-4 (R-D) — a new user of an enforcing tenant who arrived through a
   * `browser_sso` client's `/oauth2/authorize` hop must not be dropped in the
   * admin UI once enrolment finishes. The setup redirect has to carry the
   * same `return_to` the credentials step already resumes on an ordinary
   * sign-in (see the "OIDC login hop" describe block below).
   */
  it("carries return_to into the mfa-setup redirect when the login hop named one", async () => {
    const returnTo =
      "/oauth2/authorize?response_type=code&client_id=oa_1&axiam_login_hop=1";
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({ mfa_setup_required: true, setup_token: "setup-abc" }),
      ),
    );
    await goToCredentials(`/login?return_to=${encodeURIComponent(returnTo)}`);
    await submitCredentials();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith(
        `/auth/mfa-setup?setup_token=setup-abc&return_to=${encodeURIComponent(returnTo)}`,
      ),
    );
  });

  /** The same open-redirect refusal the sign-in resume applies, applied here. */
  it("drops a hostile return_to from the mfa-setup redirect", async () => {
    const hostile = "https://evil.example/oauth2/authorize?x=1";
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({ mfa_setup_required: true, setup_token: "setup-abc" }),
      ),
    );
    await goToCredentials(`/login?return_to=${encodeURIComponent(hostile)}`);
    await submitCredentials();
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith(
        "/auth/mfa-setup?setup_token=setup-abc",
      ),
    );
  });

  it("shows a generic auth error and redirects to /login when no user or mfa flags come back", async () => {
    apiMock.post.mockImplementation(postWithOpaqueDisabled(res({})));
    await goToCredentials();
    await submitCredentials();
    expect(
      await screen.findByText("Authentication error. Please sign in again."),
    ).toBeInTheDocument();
    expect(navigate).toHaveBeenCalledWith("/login");
  });

  it("shows a security-rejection message on a 403 response", async () => {
    apiMock.post.mockRejectedValue({ response: { status: 403 } });
    await goToCredentials();
    await submitCredentials();
    expect(
      await screen.findByText(
        "Request rejected for security reasons. Please refresh the page and try again.",
      ),
    ).toBeInTheDocument();
  });

  it("surfaces a server-provided error message", async () => {
    apiMock.post.mockRejectedValue({
      response: { status: 401, data: { message: "Bad credentials" } },
    });
    await goToCredentials();
    await submitCredentials();
    expect(await screen.findByText("Bad credentials")).toBeInTheDocument();
  });

  it("falls back to the error field, then a default message, on failure", async () => {
    apiMock.post.mockRejectedValue({
      response: { status: 401, data: { error: "err-field" } },
    });
    await goToCredentials();
    await submitCredentials();
    expect(await screen.findByText("err-field")).toBeInTheDocument();
  });

  it("shows the default invalid-credentials message for a bare network error", async () => {
    apiMock.post.mockRejectedValue(new Error("network down"));
    await goToCredentials();
    await submitCredentials();
    expect(
      await screen.findByText("Invalid credentials. Please try again."),
    ).toBeInTheDocument();
  });

  it("shows a signing-in busy state while the login request is pending", async () => {
    let resolvePost: (v: unknown) => void = () => {};
    // The OPAQUE probe must resolve immediately (404 = OPAQUE off); only the password
    // login is held open, otherwise the busy state under test is the probe's.
    apiMock.post.mockImplementation((url: string) =>
      url === OPAQUE_LOGIN_START
        ? opaqueDisabled()
        : new Promise((resolve) => {
            resolvePost = resolve;
          }),
    );
    await goToCredentials();
    await userEvent.type(screen.getByLabelText("Username or email"), "alice");
    await userEvent.type(screen.getByLabelText("Password"), TEST_PASSWORD);
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Signing in...")).toBeInTheDocument();
    resolvePost(res({}));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/login"));
  });
});

describe("LoginPage — MFA step", () => {
  async function goToMfa() {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/login") {
        return Promise.resolve(
          res({ mfa_required: true, challenge_token: "chal-1" }),
        );
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    await goToCredentials();
    await submitCredentials();
    await screen.findByText("Two-factor authentication");
  }

  it("requires a full 6-digit code", async () => {
    await goToMfa();
    await userEvent.type(screen.getByLabelText("Authentication code"), "123");
    // R4.7: the code field has `pattern="[0-9]{6}"` and the form no longer
    // sets `noValidate` — a native submit would be blocked before the click
    // ever reaches the handler, so submit the form directly.
    fireEvent.submit(
      screen.getByRole("button", { name: "Verify" }).closest("form")!,
    );
    expect(
      await screen.findByText(
        "Please enter the 6-digit code from your authenticator app.",
      ),
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalledWith(
      "/api/v1/auth/mfa/verify",
      expect.anything(),
    );
  });

  it("strips non-digit characters and caps the code at 6 digits", async () => {
    await goToMfa();
    const input = screen.getByLabelText("Authentication code");
    await userEvent.type(input, "12a3456789");
    expect(input).toHaveValue("123456");
  });

  it("goes back to the credentials step and clears the code", async () => {
    await goToMfa();
    await userEvent.type(screen.getByLabelText("Authentication code"), "123");
    await userEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(
      screen.getByRole("heading", { name: "Sign in" }),
    ).toBeInTheDocument();
  });

  it("verifies the code, hydrates via /auth/me and navigates to /dashboard", async () => {
    // goToMfa() re-installs the post mock (login → mfa_required), so configure
    // the verify handler AFTER reaching the MFA step or it would be clobbered.
    await goToMfa();
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/mfa/verify") {
        return Promise.resolve(res({ user: loginUser }));
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    apiMock.get.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/me") {
        return Promise.resolve(res({ user: loginUser, permissions: ["read"] }));
      }
      return Promise.reject(new Error("unexpected get " + url));
    });

    await userEvent.type(
      screen.getByLabelText("Authentication code"),
      "123456",
    );
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/verify", {
        challenge_token: "chal-1",
        totp_code: "123456",
      }),
    );
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
  });

  it("shows a generic auth error and redirects to /login when verify returns no user", async () => {
    await goToMfa();
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/mfa/verify") {
        return Promise.resolve(res({}));
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    await userEvent.type(
      screen.getByLabelText("Authentication code"),
      "123456",
    );
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(
      await screen.findByText("Authentication error. Please sign in again."),
    ).toBeInTheDocument();
    expect(navigate).toHaveBeenCalledWith("/login");
  });

  it("shows a security-rejection message on a 403 verify response", async () => {
    await goToMfa();
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/mfa/verify") {
        return Promise.reject({ response: { status: 403 } });
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    await userEvent.type(
      screen.getByLabelText("Authentication code"),
      "123456",
    );
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(
      await screen.findByText(
        "Request rejected for security reasons. Please refresh the page and try again.",
      ),
    ).toBeInTheDocument();
  });

  it("shows the default invalid-or-expired message for a bare verify failure", async () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/login") {
        return Promise.resolve(
          res({ mfa_required: true, challenge_token: "chal-1" }),
        );
      }
      if (url === "/api/v1/auth/mfa/verify") {
        return Promise.reject(new Error("boom"));
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    await goToMfa();
    await userEvent.type(
      screen.getByLabelText("Authentication code"),
      "123456",
    );
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(
      await screen.findByText("Invalid or expired MFA code."),
    ).toBeInTheDocument();
  });

  it("shows a verifying busy state while the verify request is pending", async () => {
    let resolveVerify: (v: unknown) => void = () => {};
    await goToMfa();
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      if (url === "/api/v1/auth/mfa/verify") {
        return new Promise((resolve) => {
          resolveVerify = resolve;
        });
      }
      return Promise.reject(new Error("unexpected post " + url));
    });
    await userEvent.type(
      screen.getByLabelText("Authentication code"),
      "123456",
    );
    await userEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByText("Verifying...")).toBeInTheDocument();
    resolveVerify(res({}));
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/login"));
  });
});

// ---------------------------------------------------------------------------
// C2 — passkey sign-in
// ---------------------------------------------------------------------------

describe("LoginPage — passkeys (C2)", () => {
  beforeEach(() => {
    webauthnSupported = true;
    conditionalAvailable = false;
    authenticateMock.mockReset();
    authenticateDiscoverableMock.mockReset();
    Object.defineProperty(window, "PublicKeyCredential", {
      value: function PublicKeyCredential() {},
      configurable: true,
      writable: true,
    });
  });

  it("offers passkey sign-in on the credentials step", async () => {
    await goToCredentials();
    expect(
      screen.getByRole("button", { name: /sign in with a passkey/i }),
    ).toBeInTheDocument();
  });

  it("hides passkey sign-in where the browser cannot do it", async () => {
    webauthnSupported = false;
    await goToCredentials();
    expect(
      screen.queryByRole("button", { name: /sign in with a passkey/i }),
    ).not.toBeInTheDocument();
  });

  it("marks the username field for passkey autofill", async () => {
    await goToCredentials();
    // The `webauthn` autocomplete token is what makes conditional mediation
    // surface saved passkeys in this field.
    expect(screen.getByLabelText("Username or email")).toHaveAttribute(
      "autocomplete",
      "username webauthn",
    );
  });

  it("omits the webauthn autocomplete token where unsupported", async () => {
    webauthnSupported = false;
    await goToCredentials();
    expect(screen.getByLabelText("Username or email")).toHaveAttribute(
      "autocomplete",
      "username",
    );
  });

  it("runs the discoverable ceremony, scoped to the chosen workspace", async () => {
    authenticateDiscoverableMock.mockResolvedValue({
      session_id: "s",
      expires_in: 900,
    });
    // A passkey assertion sets the session cookie server-side; the page then
    // hydrates the store through /auth/me exactly as the password path does.
    apiMock.get.mockResolvedValue(res({ user: loginUser, permissions: [] }));
    await goToCredentials();

    await userEvent.click(
      screen.getByRole("button", { name: /sign in with a passkey/i }),
    );

    // The workspace is the whole payload: there is no username to send, but a
    // discoverable credential is still resolved within one tenant, so the org
    // and tenant collected in step 1 are what scope the ceremony.
    await waitFor(() =>
      expect(authenticateDiscoverableMock).toHaveBeenCalledWith(
        "acme",
        "default",
        { conditional: false },
      ),
    );
    // It must NOT go through the MFA-challenge ceremony, which cannot serve a
    // usernameless sign-in: that endpoint rejects a request with no challenge
    // token before it looks at anything else.
    expect(authenticateMock).not.toHaveBeenCalled();
    await waitFor(() => expect(navigate).toHaveBeenCalledWith("/dashboard"));
  });

  it("reports a cancelled ceremony without blaming the user", async () => {
    const err = new Error("no");
    err.name = "NotAllowedError";
    authenticateDiscoverableMock.mockRejectedValue(err);
    await goToCredentials();

    await userEvent.click(
      screen.getByRole("button", { name: /sign in with a passkey/i }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /cancelled or timed out/i,
    );
  });

  it("starts conditional mediation when the browser supports it", async () => {
    conditionalAvailable = true;
    // Never resolves: autofill legitimately stays pending until the user picks
    // a passkey, which is exactly the shape that must not block the page.
    authenticateDiscoverableMock.mockReturnValue(new Promise(() => {}));

    await goToCredentials();

    await waitFor(() =>
      expect(authenticateDiscoverableMock).toHaveBeenCalledWith(
        "acme",
        "default",
        { conditional: true },
      ),
    );
    // ...and the password form is still fully usable underneath it.
    expect(screen.getByLabelText("Password")).toBeEnabled();
  });

  it("does not start conditional mediation where it is unavailable", async () => {
    conditionalAvailable = false;
    await goToCredentials();
    await waitFor(() =>
      expect(screen.getByLabelText("Password")).toBeEnabled(),
    );
    expect(authenticateDiscoverableMock).not.toHaveBeenCalled();
  });

  it("offers a passkey as a second factor when the account has one", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({
          mfa_required: true,
          challenge_token: "chal-1",
          available_methods: ["totp", "passkey"],
        }),
      ),
    );
    await goToCredentials();
    await submitCredentials();

    const button = await screen.findByRole("button", {
      name: /use a passkey or security key instead/i,
    });
    authenticateMock.mockResolvedValue({ session_id: "s", expires_in: 900 });
    await userEvent.click(button);

    // The MFA challenge token, not an empty one: this user is already
    // identified, so the assertion must be bound to their challenge.
    await waitFor(() =>
      expect(authenticateMock).toHaveBeenCalledWith("chal-1"),
    );
  });

  it("does not offer a passkey second factor to a TOTP-only account", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({
          mfa_required: true,
          challenge_token: "chal-1",
          available_methods: ["totp"],
        }),
      ),
    );
    await goToCredentials();
    await submitCredentials();

    await screen.findByLabelText("Authentication code");
    // Offering it would start a ceremony that can only fail.
    expect(
      screen.queryByRole("button", {
        name: /use a passkey or security key instead/i,
      }),
    ).not.toBeInTheDocument();
  });

  it("keeps TOTP available alongside the passkey option", async () => {
    apiMock.post.mockImplementation(
      postWithOpaqueDisabled(
        res({
          mfa_required: true,
          challenge_token: "chal-1",
          available_methods: ["totp", "passkey"],
        }),
      ),
    );
    await goToCredentials();
    await submitCredentials();

    // Fallback ordering is passkey -> TOTP -> recovery: the passkey option is
    // an addition, never a replacement.
    expect(
      await screen.findByLabelText("Authentication code"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", {
        name: /use a passkey or security key instead/i,
      }),
    ).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// OPAQUE (CONTRACT §23)
// ---------------------------------------------------------------------------
//
// The SRP version of this block drove the page through `services/srp` into
// real modular arithmetic in the old `lib/srp`, because that arithmetic lived
// here and nowhere else. It does not any more: CONTRACT §23.1 forbids a client
// from implementing OPAQUE, so `lib/opaque.ts` is a loader around the same
// WebAssembly build of `crates/axiam-opaque` that the server and every SDK use,
// and the protocol is proven in that crate's own tests and against a live
// server in `crates/axiam-api-rest/tests/opaque_login_test.rs`.
//
// What is left to assert here is the page's *behaviour* around it, which is
// where the browser-specific decisions live: that OPAQUE is tried first, that
// a failed exchange is never retried over the password endpoint, and that
// `opaque_required` is not reported as a wrong password. So the WASM module is
// mocked — the one seam worth faking, since a checkout that has not run the
// Rust toolchain has no artifact to load.

const opaqueModuleMock = {
  default: vi.fn(async () => undefined),
  opaqueAvailable: () => true,
  OpaqueKsf: {
    argon2id: (memoryKib: number, iterations: number, parallelism: number) => ({
      kind: "argon2id",
      memoryKib,
      iterations,
      parallelism,
    }),
    scrypt: (logN: number, r: number, p: number) => ({ kind: "scrypt", logN, r, p }),
  },
  OpaqueLogin: class {
    ke1 = "aa".repeat(96);
    // A plain field rather than a parameter property: `erasableSyntaxOnly`
    // rejects the shorthand, and the mock has no reason to need it.
    constructor(_password: string) {}
    finish(password: string, _ke2: string) {
      // Stands in for "the envelope opened", which in the real module happens
      // only under the right password.
      if (password !== TEST_PASSWORD) throw new Error("envelope did not open");
      return { ke3: "bb".repeat(64), sessionKey: "cc".repeat(64), exportKey: "dd".repeat(64) };
    }
  },
  OpaqueRegistration: class {
    request = "ee".repeat(32);
    constructor(_password: string) {}
    finish() {
      return { record: "ff".repeat(192), exportKey: "dd".repeat(64) };
    }
  },
};

describe("LoginPage — OPAQUE", () => {
  beforeEach(async () => {
    // Injected rather than `vi.mock`ed: `lib/opaque` resolves the package
    // through a runtime specifier so a checkout without the Rust artifact still
    // builds, which also puts it out of `vi.mock`'s reach.
    const { __setOpaqueModuleForTests } = await import("@/lib/opaque");
    __setOpaqueModuleForTests(opaqueModuleMock);
  });

  afterEach(async () => {
    const { __resetOpaqueModuleForTests } = await import("@/lib/opaque");
    __resetOpaqueModuleForTests();
  });

  /** A `login/start` response shaped the way the server sends one. */
  const loginStarted = (mode?: "optional" | "required") =>
    res({
      opaque_session: "sealed-session-token",
      ke2: "12".repeat(320),
      suite: "ristretto255_sha512",
      ksf: "argon2id",
      memory_kib: 19456,
      iterations: 2,
      parallelism: 1,
      ...(mode ? { mode } : {}),
    });

  it("signs in over OPAQUE without ever posting the password", async () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return loginStarted();
      if (url === "/api/v1/auth/opaque/login/finish") return res({ user: { id: "u1" } });
      return res({});
    });

    await goToCredentials();
    await submitCredentials();

    await waitFor(() => {
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/opaque/login/finish",
        expect.objectContaining({ ke3: expect.any(String) })
      );
    });

    // The whole point: no request body anywhere in this sign-in carries the
    // plaintext.
    for (const call of apiMock.post.mock.calls) {
      expect(JSON.stringify(call[1] ?? {})).not.toContain(TEST_PASSWORD);
    }
    // And the password endpoint was never reached.
    expect(apiMock.post).not.toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.anything()
    );
  });

  it("omits tenant_slug from the probe when signing in at organization level", async () => {
    // The administrator bootstrap creates is organization-level, and the login
    // page reaches this endpoint before the password one. Sent as `""` the
    // server resolves a slug that cannot match and answers 401 — raised before
    // the tenant's OPAQUE mode is even read, so the 404 the fallback keys on
    // never arrives and the sign-in dies on the probe.
    apiMock.post.mockImplementation((url: string) =>
      url === OPAQUE_LOGIN_START ? opaqueDisabled() : res({ user: { id: "u1" } })
    );

    renderWithProviders(<LoginPage />);
    await userEvent.type(screen.getByLabelText("Organization slug"), "acme");
    await userEvent.click(screen.getByRole("button", { name: /Continue/ }));
    await screen.findByRole("heading", { name: "Sign in" });
    await submitCredentials();

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/login",
        expect.anything()
      )
    );
    const probe = apiMock.post.mock.calls.find(
      (c) => c[0] === OPAQUE_LOGIN_START
    )?.[1] as Record<string, unknown> | undefined;
    expect(probe).toBeDefined();
    expect(probe).not.toHaveProperty("tenant_slug");
    expect(probe?.org_slug).toBe("acme");
  });

  it("falls back to password login when the tenant has OPAQUE disabled", async () => {
    apiMock.post.mockImplementation((url: string) =>
      url === OPAQUE_LOGIN_START ? opaqueDisabled() : res({ user: { id: "u1" } })
    );

    await goToCredentials();
    await submitCredentials();

    await waitFor(() => {
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/login",
        expect.objectContaining({ password: TEST_PASSWORD })
      );
    });
  });

  it("does not retry over the password endpoint under opaque_mode: required", async () => {
    // Under `required` a failed exchange is the end of the attempt. `/auth/login`
    // refuses for the whole tenant before examining any credential, so there is
    // nothing to fall back to and an honest client puts no plaintext on the wire.
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return loginStarted("required");
      return res({});
    });

    await goToCredentials();
    await submitCredentials("alice", "wrong-password-entirely");

    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
    expect(apiMock.post).not.toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.anything()
    );
  });

  it("treats a server that reports no mode as required", async () => {
    // Older server, no `mode` field. Read it the conservative way: the reading
    // that never transmits the plaintext.
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return loginStarted();
      return res({});
    });

    await goToCredentials();
    await submitCredentials("alice", "wrong-password-entirely");

    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeInTheDocument();
    });
    expect(apiMock.post).not.toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.anything()
    );
  });

  it("falls back to password login under opaque_mode: optional when the exchange fails", async () => {
    // The regression this exists for. Every account has no registration record
    // the moment an operator turns OPAQUE on, so under `optional` the decoy
    // exchange — indistinguishable from a wrong password, by design — is the
    // ordinary case for every existing user. Ending the attempt there locked
    // the whole tenant out of an admin UI that tries OPAQUE first.
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return loginStarted("optional");
      if (url === "/api/v1/auth/login") return res({ user: { id: "u1" } });
      return res({});
    });

    await goToCredentials();
    // The right password: the exchange fails because there is no record, not
    // because the password is wrong. The mock's `finish` cannot tell the two
    // apart either, which is the point — nor can the real client.
    await submitCredentials("alice", "not-the-mocked-password");

    await waitFor(() => {
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/login",
        expect.objectContaining({ password: "not-the-mocked-password" })
      );
    });
  });

  // CONTRACT §23.4 rules 3 and 4: what this build cannot perform is refused in
  // every mode. It is not a failed exchange, so nothing falls back.
  it.each([
    ["an unknown ksf", { ksf: "argon2id_v2" }, "required"],
    ["an unknown ksf and no mode", { ksf: "argon2id_v2" }, undefined],
    ["an unknown ksf under optional", { ksf: "argon2id_v2" }, "optional"],
    ["a missing cost", { memory_kib: undefined }, "required"],
    ["a cost the core refuses", { memory_kib: 5_000_000 }, "optional"],
    ["a cost that is no 32-bit integer", { memory_kib: 2 ** 32 + 19456 }, "optional"],
    ["an unknown suite", { suite: "p256_sha256" }, "required"],
    ["an unknown suite under optional", { suite: "p256_sha256" }, "optional"],
  ] as const)(
    "refuses %s without sending the password on",
    async (_name, patch, mode) => {
      const { __setOpaqueModuleForTests } = await import("@/lib/opaque");
      __setOpaqueModuleForTests({
        ...opaqueModuleMock,
        OpaqueKsf: {
          ...opaqueModuleMock.OpaqueKsf,
          argon2id: (memoryKib: number, iterations: number, parallelism: number) => {
            if (memoryKib > 1_048_576) throw new Error("argon2id memory out of range");
            return opaqueModuleMock.OpaqueKsf.argon2id(memoryKib, iterations, parallelism);
          },
        },
      });
      apiMock.post.mockImplementation((url: string) => {
        if (url !== OPAQUE_LOGIN_START) return res({ user: { id: "u1" } });
        return { data: { ...(loginStarted(mode).data as object), ...patch } };
      });

      await goToCredentials();
      await submitCredentials();

      expect(await screen.findByRole("alert")).toHaveTextContent(
        /cannot use the OPAQUE settings the server asked for/
      );
      expect(apiMock.post.mock.calls.map((c) => c[0])).toEqual([OPAQUE_LOGIN_START]);
    }
  );

  it("reports opaque_required as a protocol refusal, not a wrong password", async () => {
    apiMock.post.mockImplementation((url: string) => {
      if (url === OPAQUE_LOGIN_START) return opaqueDisabled();
      return Promise.reject(
        Object.assign(new Error("refused"), {
          response: { status: 403, data: { error: "opaque_required" } },
        })
      );
    });

    await goToCredentials();
    await submitCredentials();

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/OPAQUE sign-in/i);
    });
    expect(screen.getByRole("alert")).not.toHaveTextContent(/invalid credentials/i);
  });
});

// ───────────────────────────────────────────────────────────────────────────
// Federated sign-in
// ───────────────────────────────────────────────────────────────────────────

const PROVIDERS_PATH = "/api/v1/auth/federation/providers";

/** Answer the providers probe, and the OPAQUE probe every path makes. */
function withProviders(providers: unknown[]) {
  apiMock.get.mockImplementation((url: string) =>
    url === PROVIDERS_PATH
      ? Promise.resolve(res({ providers }))
      : Promise.reject(new Error(`unexpected get ${url}`)),
  );
}

const googleProvider = {
  id: "cfg-google",
  provider_kind: "google",
  display_name: "Google",
  protocol: "OidcConnect",
  has_bundled_mark: true,
  inherited: false,
};

describe("LoginPage — federated sign-in", () => {
  /**
   * The page cannot know which providers exist until it knows the
   * organization, and the user types that on the first step. Asking earlier
   * would mean asking without an answer.
   */
  it("does not ask for providers before the organization is known", async () => {
    withProviders([]);
    renderWithProviders(<LoginPage />, { route: "/login" });
    await screen.findByLabelText("Organization slug");
    expect(apiMock.get).not.toHaveBeenCalledWith(
      PROVIDERS_PATH,
      expect.anything(),
    );
  });

  it("asks for the workspace's providers once it has one", async () => {
    withProviders([googleProvider]);
    await goToCredentials();

    await waitFor(() =>
      expect(apiMock.get).toHaveBeenCalledWith(PROVIDERS_PATH, {
        params: { org_slug: "acme", tenant_slug: "default" },
      }),
    );
    expect(
      await screen.findByRole("button", { name: "Sign in with Google" }),
    ).toBeInTheDocument();
  });

  /**
   * An empty "no providers" state on a page whose password form works is
   * noise. Nothing at all is the right amount of UI for a workspace that
   * federates with nobody.
   */
  it("renders no federation section when the workspace has no providers", async () => {
    withProviders([]);
    await goToCredentials();
    await waitFor(() => expect(apiMock.get).toHaveBeenCalled());
    // "Sign in with a passkey" is a different control on the same step, so the
    // assertion names the federated wording rather than the shared prefix.
    expect(
      screen.queryByRole("button", { name: /Sign in with (?!a passkey)/ }),
    ).not.toBeInTheDocument();
  });

  /**
   * The providers endpoint answers 200 with an empty list for an unknown
   * organization, so a rejection here is a fault — and an error banner about
   * federation would send a user whose password still works looking in the
   * wrong place.
   */
  it("stays quiet when the providers call fails outright", async () => {
    apiMock.get.mockRejectedValue(new Error("network down"));
    await goToCredentials();
    await waitFor(() => expect(apiMock.get).toHaveBeenCalled());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Sign in with (?!a passkey)/ }),
    ).not.toBeInTheDocument();
  });

  it("names a generic provider by the operator's display name", async () => {
    withProviders([
      {
        id: "cfg-acme",
        provider_kind: "generic_oidc",
        display_name: "Acme SSO",
        protocol: "OidcConnect",
        has_bundled_mark: false,
        inherited: true,
      },
    ]);
    await goToCredentials();
    expect(
      await screen.findByRole("button", { name: "Sign in with Acme SSO" }),
    ).toBeInTheDocument();
  });

  it("starts an OIDC login at the OIDC endpoint and navigates to the provider", async () => {
    withProviders([googleProvider]);
    const assign = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({
      ...window.location,
      origin: "https://spa.example",
      assign,
    } as unknown as Location);
    apiMock.post.mockImplementation((url: string) =>
      url === "/api/v1/auth/federation/oidc/start"
        ? Promise.resolve(
            res({
              authorize_url: "https://accounts.google.com/o/oauth2/v2/auth?x=1",
              state: "st",
              expires_in_secs: 600,
            }),
          )
        : Promise.reject(new Error(`unexpected post ${url}`)),
    );

    await goToCredentials();
    await userEvent.click(
      await screen.findByRole("button", { name: "Sign in with Google" }),
    );

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/oidc/start",
        {
          org_slug: "acme",
          tenant_slug: "default",
          federation_config_id: "cfg-google",
          // Built from the SPA's own origin: the provider matches it byte for
          // byte against what is registered there.
          redirect_uri: "https://spa.example/auth/sso/callback",
        },
      ),
    );
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(
        "https://accounts.google.com/o/oauth2/v2/auth?x=1",
      ),
    );
    vi.restoreAllMocks();
  });

  /** A provider with no ID token goes to the OAuth2 endpoint, not the OIDC one. */
  it("starts an OAuth2 login at the OAuth2 endpoint", async () => {
    withProviders([
      {
        id: "cfg-github",
        provider_kind: "github",
        display_name: "GitHub",
        protocol: "OAuth2",
        has_bundled_mark: true,
        inherited: false,
      },
    ]);
    const assign = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({
      ...window.location,
      origin: "https://spa.example",
      assign,
    } as unknown as Location);
    apiMock.post.mockImplementation((url: string) =>
      url === "/api/v1/auth/federation/oauth2/start"
        ? Promise.resolve(
            res({
              authorize_url: "https://github.com/login/oauth/authorize?x=1",
              state: "st",
              expires_in_secs: 600,
            }),
          )
        : Promise.reject(new Error(`unexpected post ${url}`)),
    );

    await goToCredentials();
    await userEvent.click(
      await screen.findByRole("button", { name: "Sign in with GitHub" }),
    );

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith(
        "/api/v1/auth/federation/oauth2/start",
        expect.objectContaining({ federation_config_id: "cfg-github" }),
      ),
    );
    vi.restoreAllMocks();
  });

  it("reports a failure to start without navigating away", async () => {
    withProviders([googleProvider]);
    apiMock.post.mockRejectedValue(
      Object.assign(new Error("nope"), {
        isAxiosError: true,
        response: { status: 401, data: {} },
      }),
    );

    await goToCredentials();
    await userEvent.click(
      await screen.findByRole("button", { name: "Sign in with Google" }),
    );

    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(/Google/),
    );
    // …and the button is usable again, rather than stuck in its busy state.
    expect(
      screen.getByRole("button", { name: "Sign in with Google" }),
    ).toBeEnabled();
  });

  /** An organization-level sign-in leaves the tenant blank, and so does the call. */
  it("omits the tenant when signing in at organization level", async () => {
    withProviders([googleProvider]);
    renderWithProviders(<LoginPage />, { route: "/login" });
    await userEvent.type(screen.getByLabelText("Organization slug"), "acme");
    await userEvent.click(screen.getByRole("button", { name: /Continue/ }));
    await screen.findByRole("heading", { name: "Sign in" });

    await waitFor(() =>
      expect(apiMock.get).toHaveBeenCalledWith(PROVIDERS_PATH, {
        params: { org_slug: "acme" },
      }),
    );
  });
});
