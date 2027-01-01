/**
 * Auth endpoint contract tests (SEC-044/CQ-F27).
 *
 * These tests verify that each auth page calls the correct /api/v1/auth/* backend
 * endpoint. They use Playwright route interception to capture the outbound request URL
 * and assert it matches the canonical path — without requiring a live backend.
 *
 * Structure is intentionally append-friendly: each flow has its own test.describe
 * block so Phase 09-04 can add additional describe blocks without conflict.
 *
 * Run target: npx playwright test --grep "Auth endpoint contract"
 */

import { test, expect } from "@playwright/test";

// These contract tests mock /api/v1/auth/* and must not carry a real session
// cookie from the shared setup project — run them unauthenticated.
test.use({ storageState: { cookies: [], origins: [] } });

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

import type { Page } from "@playwright/test";

// ---------------------------------------------------------------------------
// Capturing a request body, with a type
// ---------------------------------------------------------------------------

/**
 * A slot a `page.route` handler writes the intercepted request into.
 *
 * A plain `let body: T | null = null` does not survive typechecking here, and
 * the reason is worth stating because the obvious fix does not work either.
 * TypeScript's control-flow analysis does not track assignments made inside a
 * callback, so at the assertion the variable is still narrowed to its
 * initialiser — `null`. `expect(body).not.toBeNull()` does not widen it back
 * (it is not a type predicate), so `body?.email` is a property access on
 * `never`, which is exactly the nine errors this file used to carry. Passing
 * the narrowed variable to a generic helper does not help: `T` infers from the
 * narrowed type and collapses to `never` again.
 *
 * Holding the value in an object fixes it at the root. The slot's type comes
 * from the `captured<T>()` call that created it, not from flow analysis of a
 * variable, so it cannot be narrowed away by a callback TypeScript declines to
 * follow.
 */
interface Capture<T> {
  value: T | null;
}

/** Create an empty slot for a request body of type `T`. */
function captured<T>(): Capture<T> {
  return { value: null };
}

/**
 * Read a slot, failing with a legible message if nothing was ever captured.
 *
 * Throwing rather than asserting is deliberate: "the page never made the
 * request" and "the request carried the wrong field" are different failures,
 * and only this one can say the first out loud. The old
 * `expect(body).not.toBeNull()` reported the second even when the first had
 * happened.
 */
function requireCaptured<T>(slot: Capture<T>, what: string): T {
  if (slot.value === null) {
    throw new Error(
      `expected ${what} to have been captured, but no matching request was made`
    );
  }
  return slot.value;
}

// The request bodies under test, restated from the backend structs they pin.
//
// Deliberately declared here rather than imported from `src/services/auth.ts`:
// these are *contract* assertions, and a test that reuses the application's own
// idea of the payload agrees with the application even when the application is
// wrong. Each shape is quoted from the handler named beside it.

/** Backend `RequestResetBody` — `handlers/password_reset.rs`. */
interface RequestResetBody {
  email?: string;
  org_slug?: string;
  tenant_slug?: string;
}

/** Backend `ConfirmResetBody` — `handlers/password_reset.rs`. */
interface ConfirmResetBody {
  tenant_id?: string;
  token?: string;
  new_password?: string;
}

/** Backend `VerifyEmailRequest` — `handlers/email_verification.rs`. */
interface VerifyEmailBody {
  tenant_id?: string;
  token?: string;
}

/**
 * Answer the OPAQUE registration preflight with 404, which is how the server
 * says the tenant has OPAQUE off.
 *
 * Every page that sets a password — reset-password, change-password — now asks
 * the server to open a registration session *before* it submits, so that a
 * tenant running OPAQUE `optional` accumulates coverage instead of silently
 * enrolling nobody. These contract tests are about which endpoint the password
 * itself is posted to, so they take the OPAQUE-off path: without this, the
 * preflight is the last request the route handler sees and the page never
 * reaches the endpoint under test.
 */
async function mockOpaqueDisabled(page: Page): Promise<void> {
  await page.route("**/api/v1/auth/opaque/**", (route) => {
    route.fulfill({ status: 404, contentType: "application/json", body: "{}" });
  });
}

/**
 * Mock GET /api/v1/auth/me so the app's auth-init hook resolves as authenticated.
 * Required for protected pages (Profile, ChangePassword, MfaManagement) to render
 * instead of redirecting to /login.
 */
async function mockAuthMe(page: Page): Promise<void> {
  await page.route("**/api/v1/auth/me", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      // Matches the real backend MeResponse shape (crates/axiam-api-rest/src/
      // handlers/auth.rs) — the user is nested under `user`, and `tenant_id`
      // (23-06) is required for fetchCurrentUser() to populate the store and
      // for resendVerification's body (Pitfall 4) to be well-formed.
      body: JSON.stringify({
        user: {
          id: "contract-test-user",
          username: "contract",
          email: "contract@test.example",
          tenant_id: "11111111-1111-1111-1111-111111111111",
        },
        permissions: [],
      }),
    });
  });
  // Every authenticated page renders the user menu, whose badge lists the
  // signed-in user's pending CIBA requests (#566). Left unmocked, that GET
  // 401s against the backend and the api interceptor answers with a silent
  // /auth/refresh POST and then a redirect to /login — the same failure the
  // mfa-methods comment below records.
  await page.route((url) => url.pathname === "/api/v1/ciba/requests", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ requests: [] }),
    });
  });
}

/**
 * Mock GET /api/v1/users/{userId} (ProfilePage profile data).
 *
 * ProfilePage.getCurrentUser() addresses the user by their real id (there is
 * no `/users/me` alias) — the id comes from the auth store, which
 * `mockAuthMe` populates as "contract-test-user". A single-segment glob (`*`)
 * matches that dynamic id without crossing into `/users/me/mfa-methods`
 * (mocked separately by `mockMfaMethods`).
 */
async function mockUserProfile(page: Page): Promise<void> {
  await page.route("**/api/v1/users/*", (route) => {
    if (route.request().method() === "GET") {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "contract-test-user",
          username: "contract",
          email: "contract@test.example",
          display_name: null,
          email_verified: false,
        }),
      });
    } else {
      route.fallback();
    }
  });
}

/**
 * Mock GET /api/v1/users/me/mfa-methods (ProfilePage + MfaManagementPage).
 */
async function mockMfaMethods(page: Page): Promise<void> {
  // The app requests /api/v1/users/{userId}/mfa-methods using the REAL user id
  // (there is no `/users/me` alias — see userService.listMfaMethods), so match
  // any id segment. A stale `/users/me/...` glob left this GET unmocked, which
  // 401'd against the backend and made the api interceptor fire a silent
  // /auth/refresh POST — that extra POST desynced the enroll/confirm counter in
  // the MFA-confirm contract test, so the enroll response was wrong and the
  // TOTP dialog never opened.
  await page.route("**/api/v1/users/*/mfa-methods", (route) => {
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([]),
    });
  });
}

/**
 * Mock GET /api/v1/users/me/federation-links (ProfilePage's "Linked sign-in
 * providers" section, U-2b).
 *
 * Same failure class as `mockMfaMethods` and the CIBA badge in `mockAuthMe`:
 * this suite's session is mocked, so any GET the page makes that reaches the
 * real backend is answered 401. The api interceptor then tries a silent
 * /auth/refresh, which fails too, replays the GET, gets 401 again, and — doing
 * exactly what it should for a session that is really gone — clears the auth
 * state and sends the browser to /login, mid-click, under the button the test
 * was pressing. Unlike mfa-methods, this route really is addressed as
 * `/users/me/…` (the server reads the caller from the token), so the exact
 * path is matched.
 */
async function mockFederationLinks(page: Page): Promise<void> {
  await page.route(
    (url) => url.pathname === "/api/v1/users/me/federation-links",
    (route) => {
      if (route.request().method() === "GET") {
        route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({ links: [], providers: [] }),
        });
      } else {
        route.fallback();
      }
    },
  );
}

// ---------------------------------------------------------------------------
// Test suite — "Auth endpoint contract"
// ---------------------------------------------------------------------------

test.describe("Auth endpoint contract", () => {
  // ── Block A: Public auth flows ──────────────────────────────────────────

  test.describe("ForgotPasswordPage", () => {
    test("POST /api/v1/auth/reset — not /auth/forgot-password", async ({ page }) => {
      let capturedUrl: string | undefined;
      const body = captured<RequestResetBody>();

      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          capturedUrl = route.request().url();
          body.value = route.request().postDataJSON();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });

      await page.goto("/auth/forgot-password");
      await page.getByLabel("Email address").fill("test@example.com");
      await page.getByRole("button", { name: /Send Reset Link/i }).click();

      // Wait for the success state to appear (the page always shows success after submit)
      await expect(page.getByText(/If an account with that email exists/i)).toBeVisible();

      expect(capturedUrl).toBeDefined();
      expect(capturedUrl).toContain("/api/v1/auth/reset");
      expect(capturedUrl).not.toContain("/auth/forgot-password");

      // 23-06: RequestResetBody requires `email`; the SECFIX-06 defining
      // signal is that the body actually carries it (not just the path).
      expect(requireCaptured(body, "the POST /auth/reset body").email).toBe(
        "test@example.com"
      );
    });

    test("POST /api/v1/auth/reset carries org_slug/tenant_slug from the page URL (D-04 / Open Question 1)", async ({
      page,
    }) => {
      const body = captured<RequestResetBody>();

      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          body.value = route.request().postDataJSON();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });

      // The slug is carried in the forgot-password page's OWN URL — never
      // user-typed, never inferred from the email domain (D-04).
      await page.goto("/auth/forgot-password?org=acme-corp&tenant=production");
      await page.getByLabel("Email address").fill("test@example.com");
      await page.getByRole("button", { name: /Send Reset Link/i }).click();

      await expect(page.getByText(/If an account with that email exists/i)).toBeVisible();

      const reset = requireCaptured(body, "the POST /auth/reset body");
      expect(reset.email).toBe("test@example.com");
      expect(reset.org_slug).toBe("acme-corp");
      expect(reset.tenant_slug).toBe("production");
    });
  });

  test.describe("ResetPasswordPage", () => {
    test("POST /api/v1/auth/reset/confirm — not /auth/reset-password", async ({ page }) => {
      let capturedUrl: string | undefined;
      const body = captured<ConfirmResetBody>();
      const tenantId = "22222222-2222-2222-2222-222222222222";

      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          capturedUrl = route.request().url();
          body.value = route.request().postDataJSON();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });
      // Registered last so it wins: Playwright matches routes in reverse
      // registration order, and the catch-all above matches this URL too.
      await mockOpaqueDisabled(page);

      // Provide token + tenant_id in the query string so the form renders
      // (not the "invalid reset link" state) — mirrors VerifyEmailPage's
      // already-shipped `?token=…&tenant_id=…` pattern (Open Question 2).
      await page.goto(
        `/auth/reset-password?token=contract-test-token&tenant_id=${tenantId}`
      );

      // Fill a password that satisfies the policy checker (12+ chars, upper, lower, digit, special)
      const newPassword = "Contract@Test123!";
      await page.getByLabel("New Password").fill(newPassword);
      await page.getByLabel("Confirm Password").fill(newPassword);

      // Wait for the submit button to become enabled
      const submitBtn = page.getByRole("button", { name: /Reset Password/i });
      await expect(submitBtn).toBeEnabled({ timeout: 3_000 });
      await submitBtn.click();

      // Wait for any response (success or error state)
      await page.waitForTimeout(500);

      expect(capturedUrl).toBeDefined();
      expect(capturedUrl).toContain("/api/v1/auth/reset/confirm");
      expect(capturedUrl).not.toContain("/auth/reset-password");

      // 23-06: ConfirmResetBody requires tenant_id/token/new_password — the
      // SECFIX-06 defining signal is that the body actually carries them.
      const confirm = requireCaptured(body, "the POST /auth/reset/confirm body");
      expect(confirm.tenant_id).toBe(tenantId);
      expect(confirm.token).toBe("contract-test-token");
      expect(confirm.new_password).toBe(newPassword);
    });
  });

  test.describe("VerifyEmailPage", () => {
    test("POST /api/v1/auth/verify-email — not /auth/verify-email", async ({ page }) => {
      let capturedUrl: string | undefined;
      const body = captured<VerifyEmailBody>();
      const tenantId = "33333333-3333-3333-3333-333333333333";

      // `verifyEmail` is a POST (VerifyEmailRequest {tenant_id, token} in the
      // body) — the page's on-mount verification call, not a GET.
      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          capturedUrl = route.request().url();
          body.value = route.request().postDataJSON();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });

      // Both `token` AND `tenant_id` are required for the page to trigger
      // verification (VerifyEmailPage's hasRequiredParams gate) — Open
      // Question 2.
      await page.goto(
        `/auth/verify-email?token=contract-verify-token&tenant_id=${tenantId}`
      );

      // Wait for success state (email verified)
      await expect(page.getByText(/Email verified/i)).toBeVisible({ timeout: 5_000 });

      expect(capturedUrl).toBeDefined();
      expect(capturedUrl).toContain("/api/v1/auth/verify-email");
      expect(capturedUrl).not.toContain("/auth/verify-email?");

      // 23-06: VerifyEmailRequest requires BOTH tenant_id and token in the
      // body — the SECFIX-06 defining signal.
      const verify = requireCaptured(body, "the POST /auth/verify-email body");
      expect(verify.tenant_id).toBe(tenantId);
      expect(verify.token).toBe("contract-verify-token");
    });
  });

  // ── Block B: Authenticated profile flows ───────────────────────────────

  test.describe("ProfilePage", () => {
    test("resend-verification POST /api/v1/users/me/resend-verification — the authenticated endpoint, not the public one", async ({ page }) => {
      let capturedUrl: string | undefined;
      // Raw, not `postDataJSON()`: this request carries no body at all, and
      // the JSON accessor is the wrong instrument for asserting that.
      let capturedBody: string | null = null;

      // Mock auth init so the app treats us as authenticated
      await mockAuthMe(page);
      await mockUserProfile(page);
      await mockMfaMethods(page);
      await mockFederationLinks(page);

      // The profile button now targets `/users/me/…`, so the `**/auth/**`
      // pattern the other blocks use would never fire here.
      await page.route("**/resend-verification", (route) => {
        if (route.request().method() === "POST") {
          capturedUrl = route.request().url();
          capturedBody = route.request().postData();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });

      await page.goto("/profile");

      // The profile shows the "Unverified" badge and "Resend verification email" button
      // because email_verified is false in our mock
      const resendBtn = page.getByText(/Resend verification email/i);
      await expect(resendBtn).toBeVisible({ timeout: 5_000 });
      await resendBtn.click();

      await page.waitForTimeout(500);

      expect(capturedUrl).toBeDefined();
      // Exact pathname, so neither the unversioned root path nor the public
      // `/api/v1/auth/resend-verification` can satisfy this by containment.
      expect(new URL(capturedUrl!).pathname).toBe(
        "/api/v1/users/me/resend-verification"
      );

      // And no body. The public endpoint needs `tenant_id` + `email` because
      // anyone may call it; this one reads the address off the caller's own
      // record. That is the point of the change: the public endpoint answers a
      // constant 200 whatever happens — it must, or it would disclose which
      // addresses have accounts — so the button reported success while doing
      // nothing. Here the caller is authenticated and asking about itself, so
      // the outcome is reported honestly (409 already verified, 429 daily
      // limit).
      expect(capturedBody).toBeFalsy();
    });
  });

  test.describe("ChangePasswordPage", () => {
    test("POST /api/v1/auth/password/change — not /auth/change-password", async ({ page }) => {
      let capturedUrl: string | undefined;

      await mockAuthMe(page);

      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          capturedUrl = route.request().url();
          route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
        } else {
          route.fallback();
        }
      });
      // Registered last so it wins — see the note in ResetPasswordPage.
      await mockOpaqueDisabled(page);

      await page.goto("/profile/change-password");

      const newPassword = "Contract@Test123!";
      await page.getByLabel("Current Password").fill("OldPassword@123!");
      // `exact: true` required: getByLabel does case-insensitive SUBSTRING
      // matching, and "New Password" is a substring of "Confirm New Password",
      // so the plain locator resolves to two inputs (strict-mode violation).
      await page.getByLabel("New Password", { exact: true }).fill(newPassword);
      await page.getByLabel("Confirm New Password").fill(newPassword);

      const submitBtn = page.getByRole("button", { name: /Update Password/i });
      await expect(submitBtn).toBeEnabled({ timeout: 3_000 });
      await submitBtn.click();

      await page.waitForTimeout(500);

      expect(capturedUrl).toBeDefined();
      expect(capturedUrl).toContain("/api/v1/auth/password/change");
      expect(capturedUrl).not.toContain("/auth/change-password");
    });
  });

  test.describe("MfaManagementPage", () => {
    test("enroll POST /api/v1/auth/mfa/enroll (self-service) — not the login-flow /mfa/setup/enroll", async ({ page }) => {
      let capturedEnrollUrl: string | undefined;

      await mockAuthMe(page);
      await mockMfaMethods(page);

      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          capturedEnrollUrl = route.request().url();
          // Return a mock TOTP enroll response in the real MfaEnrollResponse
          // shape ({secret_base32, totp_uri}); otherwise TotpSetupPanel throws
          // on `totp_uri.startsWith(...)` when the dialog opens.
          route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({
              secret_base32: "CONTRACTTESTBASE32SECRET",
              totp_uri: "otpauth://totp/test:contract@test.example?secret=CONTRACTTESTBASE32SECRET",
            }),
          });
        } else {
          route.fallback();
        }
      });

      await page.goto("/profile/mfa");

      const setupBtn = page.getByRole("button", { name: /Set up TOTP Authenticator/i });
      await expect(setupBtn).toBeVisible({ timeout: 5_000 });
      // A change of the sign-in methods needs the current password first.
      await page.getByLabel("Current password").fill("OldPassword@123!");
      await setupBtn.click();

      await page.waitForTimeout(500);

      expect(capturedEnrollUrl).toBeDefined();
      // MfaManagementPage is the AUTHENTICATED self-service page and must call
      // the session-authenticated enroll endpoint /api/v1/auth/mfa/enroll.
      // /api/v1/auth/mfa/setup/enroll is the LOGIN-FLOW endpoint (takes no auth
      // user, requires a login-issued setup_token, backs the public
      // MfaSetupPage) — see crates/axiam-api-rest/src/handlers/auth.rs.
      expect(new URL(capturedEnrollUrl!).pathname).toBe("/api/v1/auth/mfa/enroll");
      expect(capturedEnrollUrl).not.toContain("/mfa/setup/enroll");
    });

    test("confirm POST /api/v1/auth/mfa/confirm (self-service) — not the login-flow /mfa/setup/confirm", async ({ page }) => {
      let capturedConfirmUrl: string | undefined;
      let capturedConfirmBody: unknown;

      await mockAuthMe(page);
      await mockMfaMethods(page);

      // Route for both enroll (first POST) and confirm (second POST)
      let enrollDone = false;
      await page.route("**/auth/**", (route) => {
        if (route.request().method() === "POST") {
          if (!enrollDone) {
            // First POST = enroll
            enrollDone = true;
            route.fulfill({
              status: 200,
              contentType: "application/json",
              // Must match the real MfaEnrollResponse shape
              // ({secret_base32, totp_uri}) or TotpSetupPanel throws on
              // `totp_uri.startsWith(...)` and the dialog never renders,
              // blocking the confirm step below.
              body: JSON.stringify({
                secret_base32: "CONTRACTTESTBASE32SECRET",
                totp_uri: "otpauth://totp/test:contract@test.example?secret=CONTRACTTESTBASE32SECRET",
              }),
            });
          } else {
            // Second POST = confirm
            capturedConfirmUrl = route.request().url();
            capturedConfirmBody = route.request().postDataJSON();
            route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
          }
        } else {
          route.fallback();
        }
      });

      await page.goto("/profile/mfa");

      // Click "Set up TOTP" to trigger enroll
      const setupBtn = page.getByRole("button", { name: /Set up TOTP Authenticator/i });
      await expect(setupBtn).toBeVisible({ timeout: 5_000 });
      // A change of the sign-in methods needs the current password first.
      await page.getByLabel("Current password").fill("OldPassword@123!");
      await setupBtn.click();

      // Wait for the TOTP dialog to appear
      await expect(page.getByRole("dialog", { name: /Set up TOTP/i })).toBeVisible({
        timeout: 3_000,
      });

      // Fill in a 6-digit code and submit
      const codeInput = page.getByLabel("Verification Code");
      await expect(codeInput).toBeVisible();
      await codeInput.fill("123456");

      await page.getByRole("button", { name: /Confirm/i }).click();

      await page.waitForTimeout(500);

      expect(capturedConfirmUrl).toBeDefined();
      // Self-service confirm endpoint (session-authenticated,
      // AuthenticatedUser). /api/v1/auth/mfa/setup/confirm is the login-flow
      // endpoint (setup_token; issues login cookies; backs MfaSetupPage) — see
      // crates/axiam-api-rest/src/handlers/auth.rs.
      expect(new URL(capturedConfirmUrl!).pathname).toBe("/api/v1/auth/mfa/confirm");
      expect(capturedConfirmBody).toEqual({
        totp_code: "123456",
        current_password: "OldPassword@123!",
      });
      expect(capturedConfirmUrl).not.toContain("/mfa/setup/confirm");
    });
  });
});

// ---------------------------------------------------------------------------
// Test suite — "Silent refresh CSRF contract" (CQ-F28 / T-09-07)
//
// Proves the app's boot/silent refresh POST goes through the `api` axios
// instance (whose request interceptor attaches X-CSRF-Token) rather than bare
// axios. Driving through the app boot is essential: a raw fetch would NOT
// attach CSRF and would falsely fail — the intercept must observe the app's
// own refresh so the api-instance interceptor runs.
// ---------------------------------------------------------------------------

test.describe("Silent refresh CSRF contract", () => {
  test("boot refresh POST /api/v1/auth/refresh carries X-CSRF-Token header", async ({
    page,
    context,
  }) => {
    // The request interceptor reads the axiam_csrf cookie and copies it into
    // the X-CSRF-Token header on state-changing requests. Seed it so the
    // interceptor has a value to attach.
    const csrfValue = "contract-csrf-token-value";
    await context.addCookies([
      {
        name: "axiam_csrf",
        value: csrfValue,
        url: "http://localhost:5173",
      },
    ]);

    // ...and the tenant an earlier visit left behind: the boot refresh names it.
    await page.addInitScript(() => {
      localStorage.setItem("axiam.sessionTenant", "00000000-0000-0000-0000-000000000001");
    });

    // Make the first /auth/me return 401 so fetchCurrentUser() returns null,
    // which triggers the single boot refresh in useAuthInit.
    await page.route("**/api/v1/auth/me", (route) => {
      route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ error: "unauthorized" }),
      });
    });

    // Capture the refresh request's headers, then fulfill so the flow settles.
    let refreshHeaders: Record<string, string> | undefined;
    await page.route("**/api/v1/auth/refresh", (route) => {
      refreshHeaders = route.request().headers();
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({}),
      });
    });

    // Boot the app — useAuthInit runs on mount and drives the silent refresh.
    await page.goto("/");

    // Wait until the boot refresh has been observed.
    await expect.poll(() => refreshHeaders, { timeout: 5_000 }).toBeDefined();

    // The refresh POST must carry a non-empty x-csrf-token request header,
    // proving it went through the api instance (not bare axios).
    expect(refreshHeaders?.["x-csrf-token"]).toBeTruthy();
    expect(refreshHeaders?.["x-csrf-token"]).toBe(csrfValue);
  });
});
