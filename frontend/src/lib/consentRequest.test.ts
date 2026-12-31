import { describe, expect, it } from "vitest";

import { parseConsentRequest, SENSITIVE_SCOPES } from "@/lib/consentRequest";

const authorize = (query: string) => `/oauth2/authorize?${query}`;

describe("parseConsentRequest", () => {
  it("reads the client and the sensitive scopes out of the return_to", () => {
    const parsed = parseConsentRequest(
      authorize(
        "response_type=code&client_id=oa_shop&scope=openid+profile+address+phone",
      ),
    );
    expect(parsed).toEqual({
      kind: "release",
      clientId: "oa_shop",
      scopes: ["address", "phone"],
    });
  });

  /**
   * Canonical order, not request order. The server names its consent record by
   * the canonical ordering (`axiam_oauth2::sensitive::consent_version`), so a
   * page that posted the relying party's order would record a version the
   * release gate never matches — and the user would consent to something that
   * then released nothing.
   */
  it("returns the canonical order however the relying party sent it", () => {
    const reversed = parseConsentRequest(
      authorize("client_id=oa_shop&scope=phone+address"),
    );
    expect(reversed?.scopes).toEqual([...SENSITIVE_SCOPES]);
  });

  it("keeps only the sensitive scopes", () => {
    expect(
      parseConsentRequest(authorize("client_id=oa_shop&scope=openid+phone"))
        ?.scopes,
    ).toEqual(["phone"]);
  });

  /**
   * The "nothing to decide" cases, which the page answers identically.
   * A form with no subject is worse than a sentence saying there is none.
   */
  it("returns null when there is nothing to decide", () => {
    expect(parseConsentRequest(authorize("scope=address"))).toBeNull();
    expect(parseConsentRequest(authorize("scope=openid"))).toBeNull();
    expect(parseConsentRequest(null)).toBeNull();
  });

  /**
   * Without a sensitive scope the server sends the browser here for one reason:
   * the client registered itself. The question is then about the client, and
   * the whole scope set names the record (`external_consent::version`), so all
   * of it is kept, each scope once.
   */
  it("asks about the client, with every scope, when none is sensitive", () => {
    expect(
      parseConsentRequest(
        authorize("client_id=oa_shop&scope=profile+openid++profile+mcp%3Aread"),
      ),
    ).toEqual({
      kind: "client",
      clientId: "oa_shop",
      scopes: ["profile", "openid", "mcp:read"],
    });
    // The server asks about a client that wants no scope at all, too.
    expect(parseConsentRequest(authorize("client_id=oa_shop"))).toEqual({
      kind: "client",
      clientId: "oa_shop",
      scopes: [],
    });
  });

  /**
   * The value is a `return_to` first and a consent request second: everything
   * `sanitizeReturnTo` refuses is refused here too, so an off-origin or
   * off-path URL cannot reach the page as a consent question — which is what
   * stops the page rendering somebody else's `client_id` beside AXIAM's own
   * branding.
   */
  it("refuses anything sanitizeReturnTo refuses", () => {
    expect(
      parseConsentRequest("https://evil.example/oauth2/authorize?client_id=x&scope=phone"),
    ).toBeNull();
    expect(
      parseConsentRequest("//evil.example/oauth2/authorize?client_id=x&scope=phone"),
    ).toBeNull();
    expect(
      parseConsentRequest("/other/path?client_id=x&scope=phone"),
    ).toBeNull();
    expect(parseConsentRequest("/oauth2/authorize")).toBeNull();
  });

  /**
   * A scope that merely contains a sensitive name is not one — the split is on
   * whitespace and the comparison is on whole tokens, matching
   * `axiam_oauth2::sensitive::requested`.
   */
  it("does not match a scope that only looks sensitive", () => {
    expect(
      parseConsentRequest(
        authorize("client_id=oa_shop&scope=openid+phonebook%3Aread"),
      )?.kind,
    ).toBe("client");
  });

  /** Duplicates collapse, so the consented version has one name. */
  it("collapses a repeated scope", () => {
    expect(
      parseConsentRequest(authorize("client_id=oa_shop&scope=phone+phone"))
        ?.scopes,
    ).toEqual(["phone"]);
  });

  /**
   * Beside a `request_uri` the server uses the pushed address and ignores the
   * query's own, so this page must not name an origin from it.
   */
  it("reads the redirect_uri of a plain request, and none beside a request_uri", () => {
    const redirect = "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
    const plain = authorize(`client_id=oa_shop&scope=openid${redirect}`);
    expect(parseConsentRequest(plain)?.redirectUri).toBe(
      "https://app.example/cb",
    );
    const pushed = parseConsentRequest(
      `${plain}&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ax`,
    );
    expect(pushed?.clientId).toBe("oa_shop");
    expect(pushed?.redirectUri).toBeUndefined();
  });
});
