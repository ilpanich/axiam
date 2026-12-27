import { test, expect, type Page } from "@playwright/test";
import { loginAsAdmin } from "./helpers/auth";

// ---------------------------------------------------------------------------
// Renewing the session once the access cookie has expired — live backend.
// Deleting `axiam_access` is what expiry looks like from the browser.
//
// Each test signs in on its own: renewing rotates the single-use refresh token,
// which must never happen to the storage state the other specs share.
// ---------------------------------------------------------------------------

test.use({ storageState: { cookies: [], origins: [] } });

/** Every refresh the context sends, from any of its pages. */
function countRefreshes(page: Page): { count: number } {
  const seen = { count: 0 };
  page.context().on("request", (req) => {
    if (new URL(req.url()).pathname === "/api/v1/auth/refresh") seen.count += 1;
  });
  return seen;
}

test("two tabs that need a renewal at once both stay signed in", async ({ page, context }) => {
  await loginAsAdmin(page);
  const other = await context.newPage();
  await other.goto("/", { waitUntil: "networkidle" });
  const refreshes = countRefreshes(page);

  await context.clearCookies({ name: "axiam_access" });
  await Promise.all([
    page.getByRole("link", { name: "Users", exact: true }).click(),
    other.getByRole("link", { name: "Groups", exact: true }).click(),
  ]);

  await expect(page.getByRole("button", { name: /New User/ })).toBeVisible({ timeout: 30_000 });
  await expect(other.getByRole("button", { name: /New Group/ })).toBeVisible({ timeout: 30_000 });
  await expect(page).not.toHaveURL(/\/login/);
  await expect(other).not.toHaveURL(/\/login/);
  expect(refreshes.count).toBe(1);
});
