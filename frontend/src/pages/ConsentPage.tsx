/**
 * The OpenID Connect consent screen (W7, `claude_dev/basic-op-gap-plan.md` §4.8).
 *
 * `/oauth2/authorize` sends a **signed-in** browser here when a relying party
 * asks for `address` or `phone`, or registered itself with AXIAM, and no consent
 * record covers that client and that scope set. The page asks one question
 * (which one: `@/lib/consentRequest`), records the answer through
 * `POST /api/v1/account/consents/oidc-scopes`, and navigates back to the
 * authorization request either way.
 *
 * # Why "Not now" also navigates back
 *
 * Declining is not a dead end and it is not a separate protocol path. The
 * browser returns to the same authorization request carrying the login-hop
 * marker, and the server's return-leg rule
 * (`axiam_oauth2::sensitive::decide`) turns "asked once, still no consent"
 * into `access_denied`, redirected to the relying party's registered
 * `redirect_uri` with its `state`. So the relying party learns the outcome
 * through the protocol rather than through a page the user has to close, and
 * this component needs no knowledge of redirect URIs at all.
 *
 * It is also what bounds the chain at one hop: the server answers rather than
 * redirects a second time, exactly as it does for the W4 login hop.
 *
 * # Why there is no "remember this" checkbox
 *
 * There is nothing else it could mean. The consent record *is* the memory, it
 * is what the release gate reads on every UserInfo call, and it lasts until
 * the user withdraws it from Privacy & Data. A checkbox offering not to
 * remember would be offering a one-request release the release gate cannot
 * express.
 *
 * # Invariant 4
 *
 * No client registered before W7 can reach this page: `address` and `phone`
 * were unregistrable, so no authorization request could name them. A
 * deployment that turns on neither the tenant switch nor client
 * self-registration never renders it.
 */

import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { format, resolveLocale, sanitizeDisplay, useMessages } from "@/i18n";
import {
  type ConsentRequest,
  displayClientName,
  parseConsentRequest,
} from "@/lib/consentRequest";
import { sanitizeReturnTo } from "@/lib/returnTo";
import { gdprService } from "@/services/gdpr";

export function ConsentPage() {
  const [searchParams] = useSearchParams();

  // Read once from the initial URL, like `LoginPage` does and for the same
  // reason: a reload mid-decision must not change the language, the layout or
  // the request being decided.
  const [locale] = useState(() => resolveLocale(searchParams.get("ui_locale")));
  const [displayMode] = useState(() =>
    sanitizeDisplay(searchParams.get("display")),
  );
  const [returnTo] = useState<string | null>(() =>
    sanitizeReturnTo(searchParams.get("return_to")),
  );
  const [request] = useState<ConsentRequest | null>(() =>
    parseConsentRequest(searchParams.get("return_to")),
  );
  const m = useMessages(locale);

  const [saving, setSaving] = useState(false);
  const [failed, setFailed] = useState(false);

  // #1114: the client's name and origin come from the server, never from the
  // URL. Nobody can allow before they have arrived or failed; after a failed
  // lookup the page works on with the id and a note.
  const lookup = useQuery({
    queryKey: ["consent-client", request?.clientId, request?.redirectUri],
    queryFn: () =>
      gdprService.consentClient(request!.clientId, request!.redirectUri),
    enabled: request !== null,
    retry: false,
  });

  useEffect(() => {
    document.documentElement.lang = locale;
    return () => {
      document.documentElement.lang = "en";
    };
  }, [locale]);

  // Nothing to decide: no usable `return_to`, or no client in the request. Say
  // so rather than render a form with no subject.
  if (!returnTo || !request) {
    return (
      <main className="mx-auto max-w-md p-8" data-display={displayMode}>
        <p>{m.consentNothingToDo}</p>
      </main>
    );
  }

  // A full navigation, not a client-side route change: `return_to` names
  // `/oauth2/authorize`, which is the server's route and not the SPA's.
  const resume = () => {
    window.location.assign(returnTo);
  };

  const allow = async () => {
    setSaving(true);
    setFailed(false);
    try {
      await gdprService.grantScopeConsent(
        request.clientId,
        request.scopes,
        request.resource,
      );
      resume();
    } catch {
      // Deliberately not resumed on failure. Returning to the authorization
      // request now would produce `access_denied` — the answer for a user who
      // declined — and this user did not decline.
      setSaving(false);
      setFailed(true);
    }
  };

  const scopeLabels: Record<string, string> = {
    address: m.consentAddress,
    phone: m.consentPhone,
    openid: m.consentScopeOpenid,
    profile: m.consentScopeProfile,
    email: m.consentScopeEmail,
    roles: m.consentScopeRoles,
  };
  const label = (scope: string) =>
    Object.hasOwn(scopeLabels, scope)
      ? scopeLabels[scope]
      : format(m.consentScopeOther, { scope });
  const forClient = request.kind === "client";
  const client = lookup.isError ? undefined : lookup.data;
  const name = client ? displayClientName(client.name) : "";
  const origins = client?.redirect_origins ?? [];
  // Unknown counts as unverified.
  const verified = client?.verified === true;

  return (
    <main className="mx-auto max-w-md p-8" data-display={displayMode}>
      <h1 className="text-xl font-semibold">
        {forClient ? m.consentClientHeading : m.consentHeading}
      </h1>

      {/*
        The client's name, the id and the scopes reach the DOM through React value binding,
        never `dangerouslySetInnerHTML` and never an attribute built by
        concatenation — the same rule `login_hint` follows on the sign-in
        page, and for the same reason: this page does not get to assume a
        registered identifier is tame. A client that registered itself chose
        its own, possibly a URL, and its own name, so both stand apart from the
        page's words (`bdi`: their text direction stays their own) and are
        never links.
      */}
      {forClient ? (
        <>
          <p className="mt-4">{m.consentClientIntro}</p>
        </>
      ) : (
        <p className="mt-4">
          {format(m.consentIntro, { client: request.clientId })}
        </p>
      )}

      <dl className="mt-4 space-y-2 text-sm">
        {name && (
          <div>
            <dt className="text-muted-foreground">{m.consentAppName}</dt>
            <dd className="break-words text-base font-semibold">
              <bdi>{name}</bdi>
            </dd>
            {!verified && <dd>{m.consentNameUnchecked}</dd>}
          </div>
        )}
        {(forClient || name) && (
          <div>
            <dt className="text-muted-foreground">{m.consentAppId}</dt>
            <dd className="break-all font-mono">
              <bdi>{request.clientId}</bdi>
            </dd>
          </div>
        )}
        {request.resource && (
          <div>
            <dt className="text-muted-foreground">{m.consentResource}</dt>
            <dd className="break-all font-mono">
              <bdi>{request.resource}</bdi>
            </dd>
          </div>
        )}
        {origins.length > 0 && (
          <div>
            <dt className="text-muted-foreground">
              {origins.length > 1
                ? m.consentReturnsToOneOf
                : m.consentReturnsTo}
            </dt>
            {origins.map((origin) => (
              <dd key={origin} className="break-all font-mono">
                <bdi>{origin}</bdi>
              </dd>
            ))}
          </div>
        )}
      </dl>

      {lookup.isError && (
        <p className="mt-4 text-sm font-medium" role="status">
          {m.consentNameUnavailable}
        </p>
      )}

      {forClient && (
        <>
          {!verified && (
            <p className="mt-4 text-sm font-medium">
              {m.consentClientUnverified}
            </p>
          )}
          {/* M-8: a client that names no `resource` gets an `axiam:user` token,
              which the scopes listed below do not narrow. One that names a
              `resource` gets a token for that target only. */}
          {!request.resource && (
            <p className="mt-4 text-sm font-medium">{m.consentClientReach}</p>
          )}
          <p className="mt-4">
            {request.scopes.length > 0
              ? m.consentClientScopes
              : m.consentClientNoScopes}
          </p>
        </>
      )}

      <ul className="mt-4 list-disc pl-6 break-words">
        {request.scopes.map((scope) => (
          <li key={scope}>{label(scope)}</li>
        ))}
      </ul>

      <p className="mt-4 text-sm text-muted-foreground">
        {forClient ? m.consentClientWithdrawNote : m.consentWithdrawNote}
      </p>

      {failed && (
        <p className="mt-4 text-sm text-destructive" role="alert">
          {m.consentFailed}
        </p>
      )}

      {/* Stable ids, following this codebase's convention of `id` on
          interactive elements rather than a `data-testid` layer. They are the
          only handles an OIDF conformance run has on this screen: the suite's
          browser automation addresses elements by id, and the button labels are
          localised (W5 shipped five locales), so text-matching would bind the
          conformance rig to whichever locale the run happened to pick. */}
      <div className="mt-6 flex gap-3">
        <Button
          id="consent-allow"
          type="button"
          onClick={allow}
          disabled={saving || lookup.isPending}
        >
          {saving ? m.consentSaving : m.consentAllowAction}
        </Button>
        <Button
          id="consent-deny"
          type="button"
          variant="outline"
          onClick={resume}
          disabled={saving}
        >
          {m.consentDenyAction}
        </Button>
      </div>
    </main>
  );
}
