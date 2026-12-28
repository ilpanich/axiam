/**
 * Profile → linked sign-in providers, for an account without a password (H-134).
 *
 * Every API call is mocked with `page.route`, as in `auth-contract.spec.ts`, so
 * these need no backend and carry no session from the setup project.
 */
import { test, expect, type Page } from "@playwright/test";

test.use({ storageState: { cookies: [], origins: [] } });

const USER_ID = "00000000-0000-4000-8000-000000000001";
const BASE = "/api/v1/users/me/federation-links";

const link = (id: string, provider_name: string, can_step_up: boolean) => ({
  id,
  federation_config_id: `config-${id}`,
  provider_name,
  provider_kind: "generic",
  external_email: "ada@example.com",
  external_account: "ada@example.com",
  created_at: "2026-12-01T00:00:00Z",
  can_step_up,
});

/** Mock a signed-in person and their links; returns the requests made. */
async function mockProfile(
  page: Page,
  listing: () => Record<string, unknown>,
  onRemoved: () => void = () => {},
) {
  const requests: { method: string; path: string; body: unknown }[] = [];
  const user = {
    id: USER_ID,
    tenant_id: "00000000-0000-4000-8000-000000000002",
    username: "ada",
    email: "ada@example.com",
    email_verified: false,
    mfa_enabled: false,
    status: "Active",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    metadata: {},
  };
  await page.route(
    (url) => url.pathname.startsWith("/api/"),
    async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      requests.push({ method: request.method(), path, body: request.postDataJSON() });
      const json = (body: unknown) => route.fulfill({ json: body });

      if (path === "/api/v1/auth/me") return json({ user, permissions: [] });
      if (path === `/api/v1/users/${USER_ID}`) return json(user);
      if (path === `/api/v1/users/${USER_ID}/mfa-methods`) return json([]);
      if (path === BASE) return json(listing());
      if (path === `${BASE}/step-up/start`) {
        return json({
          authorize_url: "https://idp.example/authorize",
          state: "step-state",
          expires_in_secs: 600,
        });
      }
      if (path === `${BASE}/step-up/complete`) {
        return json({ step_up_token: "step-up-token-value", expires_in_secs: 300 });
      }
      if (path === `${BASE}/l-github` && request.method() === "DELETE") {
        onRemoved();
        return route.fulfill({ status: 204 });
      }
      if (path === "/api/v1/users/me/resend-verification") {
        return route.fulfill({ status: 204 });
      }
      return json({ items: [], total: 0 });
    },
  );
  return requests;
}

test.describe("Linked providers without a password", () => {
  test("confirms an unlink by signing in again at a linked provider", async ({ page, baseURL }) => {
    let removed = false;
    const requests = await mockProfile(
      page,
      () => ({
        step_up: "provider",
        links: [
          ...(removed ? [] : [link("l-github", "GitHub", false)]),
          link("l-entra", "Entra", true),
        ],
        providers: [],
      }),
      () => {
        removed = true;
      },
    );
    await page.route("https://idp.example/**", (route) =>
      route.fulfill({
        status: 302,
        headers: { Location: `${baseURL}/auth/sso/callback?code=idp-code&state=step-state` },
      }),
    );

    await page.goto("/profile");
    await page.getByRole("button", { name: "Unlink GitHub" }).click();
    await expect(page.getByLabel("Current password to unlink")).toHaveCount(0);
    await page.getByRole("button", { name: "Confirm with Entra" }).click();

    const status = page.getByRole("status").filter({ hasText: "GitHub was unlinked" });
    await expect(status).toBeFocused();
    await expect(page).toHaveURL(/\/profile$/);
    const removals = requests.filter((r) => r.method === "DELETE");
    expect(removals).toEqual([
      { method: "DELETE", path: `${BASE}/l-github`, body: { step_up_token: "step-up-token-value" } },
    ]);
    const storage = await page.evaluate(() => JSON.stringify([{ ...sessionStorage }, { ...localStorage }]));
    expect(storage).not.toContain("step-up-token-value");
    expect(storage).not.toContain("axiam.federationLink.stepUp");
  });

  test("says how to get a password when no provider can confirm", async ({ page }) => {
    const requests = await mockProfile(page, () => ({
      step_up: "unavailable",
      first_password: "verify_email_first",
      links: [link("l-github", "GitHub", false)],
      providers: [],
    }));

    await page.goto("/profile");
    const section = page.getByRole("region", { name: "Linked sign-in providers" });
    await expect(section.getByRole("status")).toContainText(
      "First verify your email address in your profile.",
    );
    await expect(section.getByRole("button", { name: /Unlink|Link|Confirm/ })).toHaveCount(0);
    await section.getByRole("button", { name: "Resend verification email" }).click();
    await expect(section.getByText("Verification email sent.", { exact: false })).toBeVisible();
    expect(requests.map((r) => r.path)).toContain("/api/v1/users/me/resend-verification");
  });

  test("explains a managed account and offers no change", async ({ page }) => {
    await mockProfile(page, () => ({
      managed: true,
      links: [link("l-github", "GitHub", true)],
      providers: [
        {
          id: "config-okta",
          provider_name: "Okta",
          provider_kind: "generic",
          protocol: "OidcConnect",
          linkable_in_browser: true,
          linkable_with_native_token: false,
        },
      ],
    }));

    await page.goto("/profile");
    const section = page.getByRole("region", { name: "Linked sign-in providers" });
    await expect(section.getByRole("status")).toContainText(
      "Your organization manages your sign-in providers.",
    );
    await expect(section.getByRole("button")).toHaveCount(0);
  });
});
