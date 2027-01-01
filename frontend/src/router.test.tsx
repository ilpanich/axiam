import { describe, it, expect } from "vitest";
import { router } from "@/router";

describe("router", () => {
  it("builds a non-empty routes array", () => {
    expect(Array.isArray(router.routes)).toBe(true);
    expect(router.routes.length).toBeGreaterThan(0);
  });

  it("registers expected top-level public paths", () => {
    const topLevelPaths = router.routes.map((r) => r.path);
    expect(topLevelPaths).toContain("/login");
    expect(topLevelPaths).toContain("/bootstrap");
    expect(topLevelPaths).toContain("/auth/forgot-password");
    expect(topLevelPaths).toContain("/auth/reset-password");
    expect(topLevelPaths).toContain("/auth/verify-email");
    // O-7: the "this wasn't me" link of an email-change notice.
    expect(topLevelPaths).toContain("/auth/email-change-report");
    expect(topLevelPaths).toContain("/auth/mfa-setup");
    // Where every identity provider returns the browser. It has to be public
    // and top-level: the visitor has no session yet, which is the point.
    expect(topLevelPaths).toContain("/auth/sso/callback");
    expect(topLevelPaths).toContain("/auth/sso/callback/:configId");
    // U-2b: where an administrator's link invitation mail lands; the invitee
    // may not be signed in yet.
    expect(topLevelPaths).toContain("/link-provider");
    expect(topLevelPaths).toContain("*");
  });

  it("registers the protected AppLayout root with nested children", () => {
    const root = router.routes.find((r) => r.path === "/");
    expect(root).toBeTruthy();
    expect(root?.children && root.children.length).toBeGreaterThan(0);

    const childPaths = (root?.children ?? []).flatMap((c) =>
      c.path ? [c.path] : (c.children ?? []).map((gc) => gc.path)
    );
    expect(childPaths).toContain("dashboard");
    expect(childPaths).toContain("users");
    expect(childPaths).toContain("organizations");
    expect(childPaths).toContain("audit-logs");
    // R4.1/R4.2a — self-service routes, no ProtectedRoute permission gate
    // (same class as dashboard/profile: authentication only).
    expect(childPaths).toContain("device");
    expect(childPaths).toContain("privacy");
    // RADIUS Live profile: gated on network:read by its ProtectedRoute.
    expect(childPaths).toContain("network");
    // O-7: gated on users:review_lock_reports by its ProtectedRoute.
    expect(childPaths).toContain("account-lock-reports");
  });
});
