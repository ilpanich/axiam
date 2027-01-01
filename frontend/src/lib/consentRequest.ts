/**
 * What a consent hop is being asked about (W7, `claude_dev/basic-op-gap-plan.md` §4.8).
 *
 * `/oauth2/authorize` sends a signed-in browser to `/consent?return_to=<path>`
 * in two cases, when no consent record covers the request:
 *
 * - it asks for `address` or `phone`: may this data be released?
 * - the client registered itself (dynamic registration or a client metadata
 *   URL): may this application act for the user, with all it asked for?
 *
 * The scopes tell the two apart, because a self-registered client can hold
 * neither `address` nor `phone` (`axiam_oauth2::external_consent`). The
 * redirect carries **no** `client_id` and **no** `scope` of its own,
 * and that is deliberate: `return_to` already contains the whole authorization
 * request, it has already been validated on both sides
 * (`@/lib/returnTo`, `axiam_oauth2::login_hop::validate_return_to`), and a
 * second copy of either value would be a second thing to keep in agreement
 * with the first — and the one an attacker would edit.
 *
 * So the page reads both back out of the value it was going to navigate to
 * anyway. If the two ever disagreed, the request the user consented to and the
 * request that gets a code would be different requests.
 *
 * # This is a display and a form input, not an authorisation
 *
 * Nothing here decides anything. The server re-derives the client and the
 * scope set from the authorization request on the return leg, re-checks the
 * tenant switch, re-checks that the client has the scopes registered, and
 * re-reads the consent record before UserInfo releases anything. A person who
 * edits this URL changes what they are *shown* and what they *ask to record* —
 * and `POST /api/v1/account/consents/oidc-scopes` refuses a client that does
 * not exist, a scope the client has not registered, and, for a client an
 * administrator registered, a scope that is not one of the two. The worst outcome is recording a consent for a release that
 * then never happens.
 */

import { sanitizeReturnTo } from "./returnTo";
import { messagesFor, resolveLocale } from "@/i18n";

/** Mirrors `axiam_oauth2::fapi::SENSITIVE_SCOPES`, in the same order. */
export const SENSITIVE_SCOPES = ["address", "phone"] as const;

export type SensitiveScope = (typeof SENSITIVE_SCOPES)[number];

export interface ConsentRequest {
  /** `release`: the sensitive scopes. `client`: a client that registered itself. */
  kind: "release" | "client";
  /** The relying party, verbatim from the authorization request. */
  clientId: string;
  /**
   * The request's `redirect_uri`. Absent for a pushed request: the server uses
   * the pushed address and ignores a copy in the query, so one found there must
   * not decide which origin is shown. Only ever sent to the server, which
   * matches it against the registration; never shown.
   */
  redirectUri?: string;
  /**
   * What the answer covers. For `client`, every scope the request names, once
   * each: the server names that record by the whole set. For `release`, the
   * sensitive scopes, in the canonical order `SENSITIVE_SCOPES` declares — not
   * the order the relying party sent.
   *
   * The server names its consent record by this same canonical ordering
   * (`axiam_oauth2::sensitive::consent_version`), so a page that posted the
   * request's order would record a version the release gate never matches.
   */
  scopes: string[];
  /**
   * The RFC 8707 target the request names, for `client` only: the answer then
   * covers that target and no other.
   */
  resource?: string;
}

/**
 * Read the client and the scopes to decide on out of a `return_to`.
 *
 * `null` when the value is not a `return_to` this page may act on at all, or
 * when it names no client — the cases a caller answers the same way, by showing
 * "there is nothing to decide here" rather than a consent form with no subject.
 */
export function parseConsentRequest(
  rawReturnTo: string | null | undefined,
): ConsentRequest | null {
  const returnTo = sanitizeReturnTo(rawReturnTo);
  if (!returnTo) return null;

  const query = returnTo.slice(returnTo.indexOf("?") + 1);
  const params = new URLSearchParams(query);

  const clientId = params.get("client_id");
  if (!clientId) return null;

  const asked = new Set(
    (params.get("scope") ?? "").split(/\s+/).filter((s) => s !== ""),
  );
  const sensitive = SENSITIVE_SCOPES.filter((s) => asked.has(s));
  const redirectUri = params.has("request_uri")
    ? undefined
    : params.get("redirect_uri") || undefined;
  return sensitive.length > 0
    ? { kind: "release", clientId, redirectUri, scopes: sensitive }
    : {
        kind: "client",
        clientId,
        redirectUri,
        scopes: [...asked],
        resource: params.get("resource")?.trim() || undefined,
      };
}

/** How many characters of a client's name the consent screen shows. */
const MAX_CLIENT_NAME = 100;

/**
 * A client's name, as text safe to show: the client chose it, so control and
 * format characters (bidirectional overrides among them) are removed and the
 * length is bounded. The server does the same; this does not rely on it.
 */
export function displayClientName(raw: string): string {
  const chars = [...raw.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "").trim()];
  return chars.length > MAX_CLIENT_NAME
    ? `${chars.slice(0, MAX_CLIENT_NAME).join("")}…`
    : chars.join("");
}

/**
 * The breadcrumb of the consent screen: it names the question the page asks, in
 * the page's language. `search` is the query string of `/consent`.
 */
export function consentCrumb(search: string): string {
  const params = new URLSearchParams(search);
  const m = messagesFor(resolveLocale(params.get("ui_locale")));
  return parseConsentRequest(params.get("return_to"))?.kind === "client"
    ? m.consentClientCrumb
    : m.consentCrumb;
}
