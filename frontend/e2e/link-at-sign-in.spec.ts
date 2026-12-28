/**
 * Linking an existing account during a provider sign-in (LINK-AT-SIGN-IN).
 *
 * Every API call, the identity provider and `/oauth2/authorize` are mocked with
 * `page.route`, so these need no backend and carry no session from the setup
 * project. The binding cookie is the server's concern and is not simulated.
 */
import { createRequire } from "node:module";
import { test, expect, type Page } from "@playwright/test";

test.use({ storageState: { cookies: [], origins: [] } });

const axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js");

const OFFER = "offer-token-abcdefghijklmnopqrstuvwxyz012345";
const HOP = "/oauth2/authorize?client_id=app&response_type=code";
const OFFER_PATH = "/api/v1/auth/federation/link-offer";
const COMPLETE_PATH = "/api/v1/users/me/federation-links/offer/complete";

interface Scenario {
  protocol: "OAuth2" | "Saml";
  mfa?: boolean;
  /** The sign-in is to another account than the offer's. */
  otherAccount?: boolean;
  /** Complete first asks for the account's password. */
  askPassword?: boolean;
}

/** Mock the deployment; returns the API requests made and the URLs loaded. */
async function mockServer(page: Page, baseURL: string, scenario: Scenario) {
  const provider = scenario.protocol === "Saml" ? "Corp SAML" : "GitHub";
  const requests: { path: string; body: unknown }[] = [];
  let signedIn = false;
  let state = "st";
  const user = {
    id: "00000000-0000-4000-8000-000000000001",
    tenant_id: "00000000-0000-4000-8000-000000000002",
    username: "bob",
    email: "bob@example.com",
  };

  await page.route(
    (url) => url.pathname.startsWith("/api/") || url.pathname.startsWith("/auth/opaque"),
    async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      requests.push({ path, body: request.postDataJSON() });
      const json = (body: unknown, status = 200) => route.fulfill({ status, json: body });

      if (path === "/api/v1/auth/me") {
        return signedIn ? json({ user, permissions: [] }) : json({}, 401);
      }
      if (path === "/api/v1/auth/refresh") return json({}, 401);
      if (path === "/api/v1/auth/federation/providers") {
        return json({
          providers: [
            {
              id: "p1",
              provider_kind: scenario.protocol === "Saml" ? "generic_saml" : "github",
              display_name: provider,
              protocol: scenario.protocol,
              has_bundled_mark: false,
              inherited: false,
            },
          ],
        });
      }
      if (path === "/api/v1/auth/federation/oauth2/start") {
        return json({ authorize_url: "https://idp.example/authorize", state, expires_in_secs: 600 });
      }
      if (path === "/api/v1/auth/federation/saml/login") {
        state = "relay";
        return json({
          sso_url: "https://idp.example/sso",
          saml_request_b64: "PHNhbWw+",
          relay_state: state,
        });
      }
      if (path === "/api/v1/auth/federation/oauth2/callback") {
        return json({ error: "conflict", message: "Not linked.", link_offer: OFFER }, 409);
      }
      if (path === OFFER_PATH) {
        return json({
          provider_name: provider,
          provider_kind: scenario.protocol === "Saml" ? "generic_saml" : "github",
          external_account: "ada@example.com",
          external_name: "octo-ada",
          email: "ada@example.com",
          org_slug: "acme",
          tenant_slug: "default",
          expires_in_secs: 900,
        });
      }
      if (path === `${OFFER_PATH}/decline`) return route.fulfill({ status: 204 });
      if (path === "/api/v1/auth/opaque/login/start") return json({}, 404);
      if (path === "/api/v1/auth/login") {
        if (scenario.mfa) return json({ mfa_required: true, challenge_token: "c" }, 202);
        signedIn = true;
        return json({ user });
      }
      if (path === "/api/v1/auth/mfa/verify") {
        signedIn = true;
        return json({ user });
      }
      if (path === COMPLETE_PATH) {
        if (scenario.otherAccount) {
          return json(
            { error: "conflict", reason_code: "signed_in_to_another_account", message: "x" },
            409,
          );
        }
        if (scenario.askPassword && !request.postDataJSON().current_password) {
          return json(
            { error: "step_up_required", reason_code: "current_password", message: "x" },
            403,
          );
        }
        return json({ link: { id: "l1", provider_name: provider }, already_linked: false });
      }
      return json({ items: [], total: 0 });
    },
  );

  await page.route("https://idp.example/**", (route) => {
    const query =
      scenario.protocol === "Saml"
        ? `error=account_exists&state=${state}&axiam_link_offer=${OFFER}`
        : `code=idp-code&state=${state}`;
    return route.fulfill({
      status: 303,
      headers: { Location: `${baseURL}/auth/sso/callback?${query}` },
    });
  });

  await page.route(
    (url) => url.pathname === "/oauth2/authorize",
    (route) => route.fulfill({ contentType: "text/html", body: "<h1>Back at the application</h1>" }),
  );

  return requests;
}

/** From a relying party's login hop to the offer on the sign-in page. */
async function reachOffer(page: Page, providerButton: RegExp) {
  await page.goto(`/login?return_to=${encodeURIComponent(HOP)}`);
  await page.getByLabel("Organization slug").fill("acme");
  await page.getByRole("button", { name: /Continue/ }).click();
  await page.getByRole("button", { name: providerButton }).click();
  await expect(page.getByRole("heading", { name: "You already have an account" })).toBeFocused();
  await expect(page).toHaveURL(/\/login\?return_to=/);
  expect(page.url()).not.toContain(OFFER);
  expect(page.url()).not.toContain("idp=");
}

async function expectAccessible(page: Page) {
  await page.addScriptTag({ path: axePath });
  const violations = await page.evaluate(async () => {
    const axe = (window as unknown as { axe: typeof import("axe-core") }).axe;
    const result = await axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
    });
    return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`);
  });
  expect(violations).toEqual([]);
}

test.describe("Linking at sign-in", () => {
  test("GitHub-like provider, password and TOTP, back into the pending request", async ({
    page,
    baseURL,
  }) => {
    const requests = await mockServer(page, baseURL!, { protocol: "OAuth2", mfa: true });
    await reachOffer(page, /Sign in with GitHub/);
    await expect(page.getByLabel("Username or email")).toHaveValue("ada@example.com");
    await expect(page.getByRole("button", { name: /Sign in with GitHub/ })).toHaveCount(0);

    await page.getByLabel("Password").fill("a-password");
    await page.getByRole("button", { name: "Sign in and link GitHub" }).click();
    await expect(page.getByRole("region", { name: "You already have an account" })).toContainText(
      "GitHub will be linked to it",
    );
    await page.getByLabel(/code/i).fill("123456");
    await page.getByRole("button", { name: "Verify" }).click();

    await expect(page.getByRole("heading", { name: "Back at the application" })).toBeVisible();
    expect(requests.filter((r) => r.path === COMPLETE_PATH)).toEqual([
      { path: COMPLETE_PATH, body: { offer: OFFER } },
    ]);
  });

  test("SAML form return, then password and its confirmation", async ({ page, baseURL }) => {
    const requests = await mockServer(page, baseURL!, { protocol: "Saml", askPassword: true });
    await reachOffer(page, /Sign in with Corp SAML/);
    await page.getByLabel("Password").fill("a-password");
    await page.getByRole("button", { name: "Sign in and link Corp SAML" }).click();

    await expect(page.getByRole("alert")).toContainText("Confirm with your password to link Corp SAML");
    await expectAccessible(page);
    await page.getByLabel("Password").fill("a-password");
    await page.getByRole("button", { name: "Link Corp SAML" }).click();
    await expect(page.getByRole("heading", { name: "Back at the application" })).toBeVisible();
    expect(requests.filter((r) => r.path === COMPLETE_PATH).map((r) => r.body)).toEqual([
      { offer: OFFER },
      { offer: OFFER, current_password: "a-password" },
    ]);
  });

  test('"Do not link" leaves an ordinary sign-in with the request kept', async ({
    page,
    baseURL,
  }) => {
    const requests = await mockServer(page, baseURL!, { protocol: "OAuth2" });
    await reachOffer(page, /Sign in with GitHub/);
    await page.getByRole("button", { name: "Do not link GitHub" }).click();
    await expect(page.getByRole("region", { name: "You already have an account" })).toHaveCount(0);
    expect(await page.evaluate(() => sessionStorage.getItem("axiam.sso.link-offer"))).toBeNull();

    await page.getByLabel("Username or email").fill("ada");
    await page.getByLabel("Password").fill("a-password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Back at the application" })).toBeVisible();
    expect(requests.map((r) => r.path)).toContain(`${OFFER_PATH}/decline`);
    expect(requests.map((r) => r.path)).not.toContain(COMPLETE_PATH);
  });

  test("signed in as somebody else: told, and free to continue", async ({ page, baseURL }) => {
    await mockServer(page, baseURL!, { protocol: "OAuth2", otherAccount: true });
    await reachOffer(page, /Sign in with GitHub/);
    await page.getByLabel("Password").fill("a-password");
    await page.getByRole("button", { name: "Sign in and link GitHub" }).click();

    const alert = page.getByRole("alert");
    await expect(alert).toBeFocused();
    await expect(alert).toContainText("You signed in as bob.");
    await expect(page.getByRole("button", { name: "Sign in to the other account" })).toBeVisible();
    await expectAccessible(page);
    await page.getByRole("button", { name: "Continue as bob" }).click();
    await expect(page.getByRole("heading", { name: "Back at the application" })).toBeVisible();
  });

  test("works by keyboard alone and passes an axe check", async ({ page, baseURL }) => {
    await mockServer(page, baseURL!, { protocol: "OAuth2" });
    await reachOffer(page, /Sign in with GitHub/);
    await expectAccessible(page);

    // From the panel's heading: decline, user name, "forgot password", password.
    await page.keyboard.press("Tab");
    await expect(page.getByRole("button", { name: "Do not link GitHub" })).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(page.getByLabel("Username or email")).toBeFocused();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Tab");
    await expect(page.getByLabel("Password")).toBeFocused();
    await page.keyboard.type("a-password");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Back at the application" })).toBeVisible();
  });
});
