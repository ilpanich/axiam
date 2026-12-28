/**
 * Two tabs whose access cookie ages out at the same instant. Each "tab" is its
 * own instance of the HTTP client and the store; the cookie jar, the server and
 * the Web Locks manager are shared, as in one browser.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import type { AxiosInstance, AxiosResponse, InternalAxiosRequestConfig } from "axios";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The server, and the browser's cookie jar. */
function fakeBrowser({ alive = true, lateCookiesMs = 100 } = {}) {
  const state = { token: 1, jar: { access: 0, refresh: alive ? 1 : 0 }, refreshes: 0 };
  const reply = (config: InternalAxiosRequestConfig, status: number) => {
    const response = { status, data: {}, headers: {}, config } as AxiosResponse;
    if (status < 400) return response;
    throw Object.assign(new Error(`HTTP ${status}`), { config, response });
  };
  const adapter = async (config: InternalAxiosRequestConfig) => {
    // Cookies are attached when the request leaves.
    const sent = { ...state.jar };
    await sleep(5);
    if (config.url === "/api/v1/auth/refresh") {
      state.refreshes += 1;
      if (sent.refresh !== state.token) return reply(config, 401);
      const next = ++state.token;
      // The token is consumed now; the winner's cookies land later.
      await sleep(lateCookiesMs);
      state.jar = { access: next, refresh: next };
      return reply(config, 200);
    }
    return reply(config, sent.access === state.token ? 200 : 401);
  };
  return { state, adapter };
}

/** A minimal exclusive `navigator.locks`, honouring `signal` while waiting. */
function fakeLocks() {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    request(_name: string, options: { signal?: AbortSignal }, fn: () => unknown) {
      const run = new Promise((resolve, reject) => {
        let aborted = false;
        options.signal?.addEventListener("abort", () => {
          aborted = true;
          reject(new DOMException("aborted", "AbortError"));
        });
        const previous = tail;
        tail = previous.then(async () => {
          if (aborted) return;
          try {
            resolve(await fn());
          } catch (error) {
            reject(error);
          }
        });
      });
      return run;
    },
  };
}

async function openTab(adapter: (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>) {
  vi.resetModules();
  const api: AxiosInstance = (await import("@/lib/api")).default;
  const { useAuthStore } = await import("@/stores/auth");
  api.defaults.adapter = adapter;
  useAuthStore.getState().setUser({
    id: "u1",
    username: "a",
    email: "a@x.io",
    permissions: [],
    tenant_id: "t1",
  });
  return { api, signedIn: () => useAuthStore.getState().isAuthenticated };
}

const original = window.location;

beforeEach(() => {
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { pathname: "/users", set href(_v: string) {} },
  });
});

afterEach(() => {
  Object.defineProperty(window, "location", { configurable: true, value: original });
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe.each([
  ["with Web Locks", true],
  ["without Web Locks", false],
])("two tabs refreshing together, %s", (_name, locks) => {
  beforeEach(() => {
    vi.stubGlobal("navigator", locks ? { locks: fakeLocks() } : {});
  });

  it("keeps both signed in", async () => {
    const browser = fakeBrowser();
    const a = await openTab(browser.adapter);
    const b = await openTab(browser.adapter);

    const results = await Promise.allSettled([
      a.api.get("/api/v1/users"),
      b.api.get("/api/v1/groups"),
    ]);

    expect(results.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    expect([a.signedIn(), b.signedIn()]).toEqual([true, true]);
    // One at a time: the tab that waited found the session renewed.
    if (locks) expect(browser.state.refreshes).toBe(1);
  });

  it("still signs both out promptly when the session is refused", async () => {
    const browser = fakeBrowser({ alive: false });
    const a = await openTab(browser.adapter);
    const b = await openTab(browser.adapter);
    const started = Date.now();

    const results = await Promise.allSettled([
      a.api.get("/api/v1/users"),
      b.api.get("/api/v1/groups"),
    ]);

    expect(results.map((r) => r.status)).toEqual(["rejected", "rejected"]);
    expect([a.signedIn(), b.signedIn()]).toEqual([false, false]);
    expect(Date.now() - started).toBeLessThan(4_000);
  });
});

describe("a lock that is never released", () => {
  it("is waited for only so long", async () => {
    vi.useFakeTimers();
    const held = {
      request: (_n: string, options: { signal: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          options.signal.addEventListener("abort", () => reject(new DOMException("", "AbortError")));
        }),
    };
    vi.stubGlobal("navigator", { locks: held });
    const browser = fakeBrowser();
    const tab = await openTab(browser.adapter);

    const result = tab.api.get("/api/v1/users");
    await vi.advanceTimersByTimeAsync(60_000);

    await expect(result).resolves.toMatchObject({ status: 200 });
  });
});
