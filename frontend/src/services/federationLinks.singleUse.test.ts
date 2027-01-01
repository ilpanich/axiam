/**
 * The two completions that spend a single-use state and code are never replayed,
 * so the session is made current BEFORE they are sent: the access cookie may
 * well have expired while the person was at the provider.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { AxiosResponse, InternalAxiosRequestConfig } from "axios";

import api from "@/lib/api";
import { useAuthStore } from "@/stores/auth";
import { federationLinksService } from "./federationLinks";

/** A server whose access cookie has expired; the refresh cookie may still hold. */
function server(refreshAlive: boolean) {
  let current = false;
  const sent: string[] = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = config.url ?? "";
    sent.push(url);
    const ok = url === "/api/v1/auth/refresh" ? refreshAlive : current;
    if (url === "/api/v1/auth/refresh" && ok) current = true;
    const response = { status: ok ? 200 : 401, data: {}, headers: {}, config } as AxiosResponse;
    if (ok) return response;
    throw Object.assign(new Error("HTTP 401"), { config, response });
  };
  return sent;
}

const original = window.location;
const adapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.getState().setUser({
    id: "u1",
    username: "a",
    email: "a@x.io",
    permissions: [],
    tenant_id: "t1",
  });
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { pathname: "/auth/sso/callback", set href(_v: string) {} },
  });
});

afterEach(() => {
  api.defaults.adapter = adapter;
  Object.defineProperty(window, "location", { configurable: true, value: original });
  vi.useRealTimers();
});

describe.each([
  ["/api/v1/users/me/federation-links/complete", () => federationLinksService.complete("s", "c", {})],
  [
    "/api/v1/users/me/federation-links/step-up/complete",
    () => federationLinksService.completeStepUp("s", "c", {}),
  ],
])("%s with an expired access cookie", (url, complete) => {
  it("renews first and sends the single-use value once", async () => {
    const sent = server(true);

    await expect(complete()).resolves.toBeDefined();

    expect(sent.filter((u) => u === url)).toHaveLength(1);
    expect(sent.indexOf("/api/v1/auth/refresh")).toBeGreaterThan(-1);
    expect(sent.indexOf(url)).toBeGreaterThan(sent.indexOf("/api/v1/auth/refresh"));
  });

  it("keeps the value and signs out when the session is refused", async () => {
    const sent = server(false);

    await expect(complete()).rejects.toBeTruthy();

    expect(sent).not.toContain(url);
    expect(useAuthStore.getState().isAuthenticated).toBe(false);
  }, 10_000);
});
