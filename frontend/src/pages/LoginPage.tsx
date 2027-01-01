import { useEffect, useState, useRef } from "react";
import { useNavigate, Link, useSearchParams } from "react-router";
import { useAuthStore } from "@/stores/auth";
import {
  webauthnService,
  isWebauthnSupported,
  isConditionalMediationAvailable,
  classifyWebauthnError,
  type WebauthnFailure,
} from "@/services/webauthn";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { PublicLayout } from "@/components/layout/PublicLayout";
import { cn } from "@/lib/utils";
import api from "@/lib/api";
import {
  fetchCurrentUser,
  withReachableTenantSelected,
} from "@/lib/fetchCurrentUser";
import { KeyRound, ChevronRight, Loader2, AlertCircle, Fingerprint } from "lucide-react";
import { getApiErrorCode, getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { sanitizeReturnTo } from "@/lib/returnTo";
import {
  ACR_MULTI_FACTOR,
  clearReauthAttempts,
  recordReauthAttempt,
  sanitizeRequiredAcr,
} from "@/lib/reauth";
import {
  type MessageKey,
  format,
  layoutClassFor,
  resolveLocale,
  sanitizeDisplay,
  sanitizeLocale,
  sanitizeLoginHint,
  useMessages,
} from "@/i18n";
import {
  OpaqueExchangeFailedError,
  OpaqueNotOfferedError,
  OpaqueUnsupportedError,
  loginOpaque,
} from "@/services/opaque";
import {
  autoRedirectAttempted,
  clearAutoRedirect,
  markAutoRedirect,
  rememberPendingSso,
  ssoCallbackUrl,
  ssoLoginService,
  submitSamlAuthnRequest,
  type PublicFederationProvider,
} from "@/services/ssoLogin";
import { ProviderSignInButton } from "@/components/providers/ProviderSignInButton";
import { LinkOfferPanel } from "@/components/federation/LinkOfferPanel";
import { useLinkOfferEnd } from "@/components/federation/useLinkOfferEnd";
import {
  clearLinkOffer,
  linkOfferProviderHint,
  linkOfferService,
  readLinkOffer,
  type LinkOfferInfo,
} from "@/services/linkOffer";

type LoginStep = "org-tenant" | "credentials" | "mfa";

/**
 * W5 — each WebAuthn failure kind's message key.
 *
 * `@/services/webauthn` keeps its own English-only `webauthnErrorMessage` for
 * the admin console, which `ui_locales` cannot reach and this wave does not
 * translate. The sign-in page maps the classified kind here instead, so the
 * five messages are translated without dragging the console's whole string
 * inventory into scope.
 *
 * `Record<WebauthnFailure, MessageKey>` is total by type: a sixth failure kind
 * added to the service does not compile until it has a message here, which is
 * the property that keeps this map from silently going stale.
 */
const WEBAUTHN_MESSAGE_KEY: Record<WebauthnFailure, MessageKey> = {
  cancelled: "webauthnCancelled",
  "already-registered": "webauthnAlreadyRegistered",
  timeout: "webauthnTimeout",
  unsupported: "webauthnUnsupported",
  unknown: "webauthnUnknown",
};

interface OrgTenantData {
  orgSlug: string;
  tenantSlug: string;
}

interface LoginResponse {
  user?: {
    id: string;
    username: string;
    email: string;
    tenant_id: string;
  };
  session_id?: string;
  expires_in?: number;
  mfa_required?: boolean;
  challenge_token?: string;
  available_methods?: string[];
  mfa_setup_required?: boolean;
  setup_token?: string;
}

/**
 * Error parameters that veto the auto-redirect when `/login` carries one.
 *
 * Defence in depth only (#833, F4-W3-04): nothing AXIAM builds puts either on
 * `/login` — a failed provider leg ends on `SsoCallbackPage`, whose "Back to
 * sign in" link carries no `idp` — so this is not the guard that stops a loop.
 * It is kept because it costs nothing and covers a hand-made or third-party
 * link back to the page.
 */
const SSO_ERROR_PARAMS = ["error", "error_description"] as const;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** `idp` as a lowercase UUID, or `null` for anything else. */
function parseIdpHint(raw: string | null): string | null {
  return raw !== null && UUID_RE.test(raw) ? raw.toLowerCase() : null;
}

/**
 * How long the "Redirecting to …" screen waits before navigating.
 *
 * 1.5 s: long enough to read the provider's name and reach the cancel button,
 * short enough that the common case (a single-IdP tenant) does not feel
 * stalled. Doubled for people who asked their system to reduce motion, who
 * skew toward assistive technology and need longer to react (WCAG 2.2.1 spirit).
 */
const AUTO_REDIRECT_DELAY_MS = 1500;
function autoRedirectDelayMs(): number {
  const reduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  return reduced ? AUTO_REDIRECT_DELAY_MS * 2 : AUTO_REDIRECT_DELAY_MS;
}

export function LoginPage() {
  const navigate = useNavigate();
  const { setUser, setTenantContext } = useAuthStore();
  const [searchParams, setSearchParams] = useSearchParams();

  // W5 — the presentation `/oauth2/authorize` asked for
  // (claude_dev/basic-op-gap-plan.md §4.5/§4.6).
  //
  // All three are read once from the initial URL, like `return_to`, and all
  // three are deliberately **not** stripped by the effect below: a user who
  // reloads this page mid-typing must not have it switch back to English,
  // shed its layout, or lose the username that was filled in for them.
  //
  // Each is sanitised here even though the server already allow-listed it.
  // Nothing stops someone handing a victim a `/login?ui_locale=…` of their
  // own, so these checks are the ones that have to hold on their own — the
  // same argument `sanitizeReturnTo` and `sanitizeRequiredAcr` make.
  const [locale] = useState(() => resolveLocale(searchParams.get("ui_locale")));
  // The locale the hop *asked for*, as opposed to the one rendered (which falls
  // back to the default): only the former is handed on with a federated
  // sign-in's hop (#832), so a retry renders exactly as this page did.
  const [requestedLocale] = useState(() =>
    sanitizeLocale(searchParams.get("ui_locale")),
  );
  const [displayMode] = useState(() =>
    sanitizeDisplay(searchParams.get("display")),
  );
  // The one value with no closed set: it is whatever identifier the relying
  // party believes this person types. It reaches the DOM through React value
  // binding and nowhere else — never `dangerouslySetInnerHTML`, never an
  // attribute built by string concatenation — which is what makes T5.2 a
  // property of how the field is written rather than of an escape somebody
  // remembered.
  const [loginHint] = useState(() =>
    sanitizeLoginHint(searchParams.get("login_hint")),
  );
  const m = useMessages(locale);

  // Derive the notice once from the initial URL so it survives stripping the
  // query param below (lazy initializer — no setState in an effect).
  const [bootstrapNotice] = useState<boolean>(
    () => searchParams.get("bootstrapped") === "1"
  );

  // W3 — the OpenID Connect login hop (claude_dev/basic-op-gap-plan.md §4.0).
  //
  // `/oauth2/authorize` sends an anonymous browser here on behalf of a client
  // registered `browser_sso`, with `?return_to=<path>` naming the authorization
  // request to resume. Both values are read once, from the URL this page was
  // loaded with, because the effect below rewrites the query string.
  //
  // `sanitizeReturnTo` is the second of the two checks the plan requires: the
  // server validated the value when it built it, and this page validates it
  // again before it will navigate. Nothing stops someone handing a victim a
  // `/login?return_to=…` of their own, so this check is the one that has to
  // hold on its own — see `@/lib/returnTo` for the rules and why they are the
  // same four the server applies.
  const [returnTo] = useState<string | null>(() =>
    sanitizeReturnTo(searchParams.get("return_to"))
  );
  // `reauth=1` says not to trust what this browser holds: either it arrived
  // believing it was signed in and was not — it presented an
  // `axiam_op_session` cookie that resolved to no live session — or the
  // authorization endpoint's honour lane needs a fresh sign-in from a live
  // session (`prompt=login`, an unmet `max_age` or `acr`, a hint naming
  // somebody else); the CIBA step-up link sets it too. Trusting whatever is
  // left in the store would be how a hop becomes a loop, so the leftovers are
  // cleared and the user is told why they are being asked again.
  const [reauthRequested] = useState<boolean>(
    () => searchParams.get("reauth") === "1"
  );
  const [reauthNotice, setReauthNotice] = useState<string | null>(null);
  // W4 — the one factor this sign-in has to demand, when the authorization
  // endpoint asked for a step-up (`?acr=…`). Allow-listed to the two values
  // AXIAM defines: this page never chooses an authentication context class and
  // never reports one — the server derives the class from what the session
  // actually proves — so anything else is dropped rather than displayed.
  const [requiredAcr] = useState(() =>
    sanitizeRequiredAcr(searchParams.get("acr"))
  );
  // G-B (W3.2) — `idp=<uuid>`, the provider `/oauth2/authorize` resolved from
  // `axiam_idp_hint` or the client's `default_idp`. Read once, like `return_to`,
  // and only ever *compared* with the ids of the providers the public listing
  // returned: it is never used to build a URL, so a hand-written
  // `/login?idp=…` can at worst start a provider this tenant already shows as a
  // button. Anything that is not a UUID is dropped here.
  //
  // That claim rests on *which* tenant: the providers are loaded only when the
  // person submits the workspace step, never from `?org=`/`?tenant=` or from
  // anything in `return_to` (#833, F4-W3-02). Loading them from the URL would
  // let a hand-made `/login?org=<theirs>&idp=<their provider>` send a visitor
  // to any tenant operator's identity provider with no click — an open
  // redirect on AXIAM's origin. Binding the workspace to the hop has to be done
  // server-side, never through a URL parameter.
  const [idpHint] = useState(() => parseIdpHint(searchParams.get("idp")));
  // #833 (F4-W3-03, D-N26) — a re-authentication is never started for the
  // person. On such a hop the matching provider is only *suggested* —
  // highlighted among the buttons — and the person has to click it.
  //
  // #838 — and when they do, the start request says `reauthenticate: true`:
  // the server then asks the provider to authenticate them again
  // (`prompt=login`/`max_age=0`, `ForceAuthn`, or the provider's own
  // parameter) and refuses an answer dated before the start where the
  // provider states one. The suggestion stays a suggestion: a plain-OAuth2
  // provider states no authentication instant, so for it the request is the
  // whole of the measure, and a click is still the person's own.
  //
  // #835 (D-N28) — which hops those are is the **server's** call, never this
  // page's reading of `return_to`: `reauth=1` (the browser's session is not to
  // be trusted — see the effect below for when that is), a step-up `acr`, or
  // `fresh=1`, which `/oauth2/authorize` adds to a first leg whose request in
  // force — inline or pushed through PAR — says `prompt=login` or `max_age=0`.
  // Under PAR this page could not see those values at all, and reading them
  // out of `return_to` was a second parser of one value (F4-W3-12, -14).
  // `fresh` is not stripped from the URL: unlike `reauth` it has no effect to
  // repeat, and a reload must stay quiet. For the same reason the strip below
  // writes it in place of a `reauth`/`acr` it removes (#836, F4-W3-17).
  const [freshAuthRequired] = useState(
    () =>
      reauthRequested ||
      requiredAcr !== null ||
      searchParams.get("fresh") === "1",
  );
  // Whether this page load is a second visit for the same provider (Back
  // button, a relying party restarting the request, a reload after "choose
  // another way"), or carries an error parameter (defence in depth; see
  // `SSO_ERROR_PARAMS`). Either way the person already saw that provider;
  // sending them there again is the loop. Evaluated once, before this page
  // records its own attempt, so it cannot see itself. The return from a failed
  // leg is quiet for a simpler reason: its link carries no `idp`.
  const [autoSuppressed] = useState(
    () =>
      SSO_ERROR_PARAMS.some((k) => searchParams.has(k)) ||
      (idpHint !== null && autoRedirectAttempted(idpHint)),
  );
  const [autoCancelled, setAutoCancelled] = useState(false);
  // Set when the timer fires. A ref, not state: StrictMode's second effect run
  // must see it, and nothing renders from it.
  const autoStarted = useRef(false);
  // W4 (T1.6) — the loop guard. `null` until the check below runs; a string is
  // the message shown *instead* of the form.
  const [loopBlocked, setLoopBlocked] = useState<string | null>(null);

  useEffect(() => {
    if (
      searchParams.get("bootstrapped") === "1" ||
      searchParams.get("org") ||
      searchParams.get("tenant") ||
      searchParams.get("reauth") ||
      searchParams.get("acr")
    ) {
      // Strip the query params so a refresh doesn't re-show the notice or
      // re-seed the workspace fields.
      //
      // `reauth` joins them: it has been acted on by the effect below, and a
      // refresh that re-ran it would sign the user out again mid-typing.
      // `return_to` deliberately does NOT — a user who reloads this page must
      // still land back on the authorization request they came from, and the
      // value is re-validated on every read anyway.
      //
      // #836 (F4-W3-17) — but `reauth` and `acr` are also two of the three
      // marks that keep this hop from auto-starting the hinted provider, and
      // `idp` stays. Stripped bare, a reload would read an unmarked hop and
      // start the provider for the person after the workspace step: the
      // unattended re-authentication D-N26 rules out, behind one reload. So
      // when this load was marked, the mark is carried on as `fresh=1`, the
      // one that has no effect to repeat: the reload stays quiet, keeps the
      // provider highlighted, and — `reauth` being gone — neither signs out
      // again nor counts as another hop for the loop guard. `fresh` is read
      // only here; the server writes it on a first leg and never reads it.
      const next = new URLSearchParams(searchParams);
      next.delete("bootstrapped");
      next.delete("org");
      next.delete("tenant");
      next.delete("reauth");
      next.delete("acr");
      if (freshAuthRequired) next.set("fresh", "1");
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams, freshAuthRequired]);

  // W3 — `reauth` mode. End whatever session this browser still holds before
  // showing the form, so that what follows is a real authentication event:
  // a new session row with a new `authenticated_at`, which is the field a
  // later wave's `max_age` and `prompt=login` are worth anything only if it
  // moves. Best-effort by design — the session may already be gone, which is
  // the very condition that produced `reauth=1` — and it clears the local
  // store either way.
  useEffect(() => {
    if (!reauthRequested) return;

    // W4 (T1.6) — the loop guard, before anything else this effect does. A
    // relying party that answers `login_required` by restarting the
    // authorization request produces a fresh, individually well-behaved chain
    // every time; from here that is an unbroken sequence of sign-in forms, and
    // after three in a minute the honest answer is to stop. See `@/lib/reauth`.
    if (returnTo && !recordReauthAttempt(returnTo)) {
      // Not derivable during render: recordReauthAttempt writes the attempt
      // to storage, so it must run exactly once, here, and its verdict can
      // only reach the render through state.
      // oxlint-disable-next-line react/set-state-in-effect
      setLoopBlocked(m.loopBlocked);
      return;
    }

    setReauthNotice(
      requiredAcr === ACR_MULTI_FACTOR ? m.reauthNoticeMfa : m.reauthNotice
    );
    void (async () => {
      try {
        await api.post("/api/v1/auth/logout");
      } catch {
        // An already-dead session answers 401. Nothing to recover: the point
        // was to leave this browser signed out, and it is.
      }
      useAuthStore.getState().clearAuth();
    })();
    // Runs once: `reauthRequested` is captured from the initial URL and never
    // changes for the life of the page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // After bootstrap, /login?bootstrapped=1&org=…&tenant=… pre-fills the
  // workspace and jumps straight to the credentials step. Lazy initializers
  // read the initial URL once (no setState in an effect).
  const [step, setStep] = useState<LoginStep>(() =>
    searchParams.get("org") || searchParams.get("tenant")
      ? "credentials"
      : "org-tenant"
  );
  const [orgTenantData, setOrgTenantData] = useState<OrgTenantData>(() => ({
    orgSlug: searchParams.get("org") ?? "",
    tenantSlug: searchParams.get("tenant") ?? "",
  }));
  // W5 (plan §4.5) — the relying party's `login_hint`, pre-filled. Seeded once
  // as the field's initial value rather than forced on every render, so the
  // first keystroke replaces it: a hint is a guess about who is at the
  // keyboard, and a field the user cannot correct would be a worse guess.
  const [username, setUsername] = useState(() => loginHint ?? "");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [mfaChallengeToken, setMfaChallengeToken] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // C2: passkey sign-in. `passkeySupported` gates the button entirely --
  // offering a control that can only fail is worse than not offering it.
  const [passkeySupported] = useState(() => isWebauthnSupported());
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  // Whether the server's MFA challenge says this user actually has a WebAuthn
  // credential. Without it the second-factor step must not offer passkey.
  const [mfaMethods, setMfaMethods] = useState<string[]>([]);
  // Guards the conditional-mediation ceremony so it is started at most once
  // per mount; a second concurrent request aborts the first in every browser.
  const conditionalStarted = useRef(false);

  // ─── Federated sign-in ────────────────────────────────────────────────────
  //
  // The provider list cannot load on mount: which providers exist depends on
  // the organization, and the page does not know it until the user types it.
  // So it is fetched when the workspace step is submitted. `null` means "not
  // asked yet" and renders nothing at all — an empty "no providers" state
  // before we have asked would be a claim we cannot support.
  const [providers, setProviders] = useState<PublicFederationProvider[] | null>(
    null,
  );
  const [providersLoading, setProvidersLoading] = useState(false);
  const [ssoBusyId, setSsoBusyId] = useState<string | null>(null);

  // ─── Linking at sign-in (LINK-AT-SIGN-IN) ─────────────────────────────────
  //
  // A provider sign-in that met an existing account left an offer for this tab.
  // The page says what would be linked before it asks for anything, and signs
  // in by its ordinary routes; `linkOfferEnd` redeems the offer afterwards.
  const [storedOffer] = useState(readLinkOffer);
  const [offerStatus, setOfferStatus] = useState<"none" | "loading" | "failed" | "shown">(
    storedOffer ? "loading" : "none",
  );
  const [offerInfo, setOfferInfo] = useState<LinkOfferInfo | null>(null);
  const offerRequested = useRef(false);
  const linkOfferEnd = useLinkOfferEnd({ locale });

  /**
   * Shared tail of every successful sign-in, whatever proved the identity.
   *
   * Password, TOTP and passkey all converge here on purpose: the session
   * cookie and CSRF rotation are set by the server response, so the only
   * client-side work left is hydrating the store. Duplicating it per method is
   * how one of them ends up skipping `/auth/me` and running with an empty
   * permissions array.
   */
  const completeSignIn = async () => {
    clearAutoRedirect();
    const hydrated = await fetchCurrentUser();
    if (!hydrated) {
      setError(m.authenticationError);
      navigate("/login");
      return;
    }
    // A tenant-restricted organization principal holds nothing in the
    // organization's own scope, so it is placed in one of the tenants it does
    // reach before the store is populated. No-op for everyone else.
    setUser(await withReachableTenantSelected(hydrated));
    setTenantContext(orgTenantData.tenantSlug, orgTenantData.orgSlug);

    // W3 — resume the authorization request this sign-in was for, if there was
    // one, the dashboard otherwise. `resumeLoginHop` re-validates `returnTo`
    // itself rather than trusting the state above — see its own doc comment —
    // and is shared with `MfaSetupPage`'s equivalent tail (M-4). A stored link
    // offer is redeemed first.
    await linkOfferEnd.finish(returnTo);
  };

  /**
   * Shared wrapper around a passkey ceremony.
   *
   * `conditional` selects passkey autofill (the browser surfaces saved
   * passkeys from the username field). In that mode the promise may never
   * settle -- the user simply may not pick one -- so failures are swallowed
   * rather than shown: an error banner for a prompt the user never engaged
   * with would be noise on a page they are still typing into.
   */
  const runPasskey = async (
    ceremony: () => Promise<unknown>,
    conditional = false,
  ) => {
    if (!conditional) {
      setPasskeyBusy(true);
      setError(null);
    }
    try {
      await ceremony();
      await completeSignIn();
    } catch (err) {
      if (!conditional) {
        setError(m[WEBAUTHN_MESSAGE_KEY[classifyWebauthnError(err)]]);
      }
    } finally {
      if (!conditional) setPasskeyBusy(false);
    }
  };

  /** Passkey as a *second factor*, against an MFA challenge token. */
  const runMfaPasskey = (challengeToken: string) =>
    runPasskey(() => webauthnService.authenticate(challengeToken));

  /**
   * Sign in with a passkey without typing a username first.
   *
   * The server issues a challenge with an empty `allowCredentials`, so the
   * authenticator offers whichever discoverable credential it holds for this
   * relying party and the assertion itself identifies the user.
   *
   * The workspace still has to be named, because a discoverable credential is
   * resolved within one tenant -- which is why this is reachable only from the
   * credentials step, after the org/tenant step has collected it.
   */
  const runDiscoverablePasskey = (conditional = false) =>
    runPasskey(
      () =>
        webauthnService.authenticateDiscoverable(
          orgTenantData.orgSlug,
          orgTenantData.tenantSlug,
          { conditional },
        ),
      conditional,
    );

  const handleDiscoverablePasskey = () => runDiscoverablePasskey();

  /**
   * C2: conditional mediation ("passkey autofill") -- the browser offers saved
   * passkeys inside the username field rather than behind a button.
   *
   * Started once per mount, on the credentials step only, and only where the
   * browser actually advertises support. Everything about it degrades quietly:
   * a browser without conditional mediation simply keeps the explicit button,
   * and a user who ignores the autofill entry never sees an error, because the
   * ceremony they never engaged with is not a failure worth reporting.
   */
  useEffect(() => {
    if (step !== "credentials" || !passkeySupported || conditionalStarted.current) {
      return;
    }
    // Nothing may sign in before a stored link offer has been shown.
    if (offerStatus === "loading" || offerStatus === "failed") return;
    let cancelled = false;
    void (async () => {
      if (!(await isConditionalMediationAvailable()) || cancelled) return;
      conditionalStarted.current = true;
      await runDiscoverablePasskey(true);
    })();
    return () => {
      cancelled = true;
    };
    // `runDiscoverablePasskey` closes over navigation state and the workspace
    // slugs, neither of which changes within a step, and re-running this effect
    // would start a second ceremony that aborts the first.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, passkeySupported, offerStatus]);

  /**
   * Fetch the sign-in buttons for a workspace.
   *
   * Failures are swallowed on purpose. The providers endpoint answers 200 with
   * an empty list for an unknown organization, so the only way here is a
   * network or server fault — and an error banner about federation on a page
   * whose password form still works would send the user looking in the wrong
   * place. The buttons simply do not appear.
   */
  const loadProviders = async (orgSlug: string, tenantSlug: string) => {
    setProvidersLoading(true);
    try {
      setProviders(
        await ssoLoginService.listProviders(
          orgSlug.trim(),
          tenantSlug.trim() || undefined,
        ),
      );
    } catch {
      setProviders([]);
    } finally {
      setProvidersLoading(false);
    }
  };

  const loadOffer = async (offer: string) => {
    setOfferStatus("loading");
    try {
      const info = await linkOfferService.describe(offer);
      const workspace = { orgSlug: info.org_slug, tenantSlug: info.tenant_slug ?? "" };
      setOrgTenantData(workspace);
      setUsername(info.email);
      setStep("credentials");
      setOfferInfo(info);
      setOfferStatus("shown");
      void loadProviders(workspace.orgSlug, workspace.tenantSlug);
    } catch (err) {
      if (getApiErrorStatus(err) === 401) {
        clearLinkOffer();
        setError(
          format(m.linkOfferExpired, {
            provider: linkOfferProviderHint() ?? m.linkOfferYourProvider,
          }),
        );
        setOfferStatus("none");
      } else {
        // Nothing is asked for until the offer can be shown.
        setOfferStatus("failed");
      }
    }
  };

  useEffect(() => {
    if (!storedOffer || offerRequested.current) return;
    offerRequested.current = true;
    void loadOffer(storedOffer.offer);
    // Once per mount: the offer is read from storage when the page is opened.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const declineOffer = () => {
    if (storedOffer) {
      // Best effort: the row expires by itself.
      void linkOfferService.decline(storedOffer.offer).catch(() => undefined);
    }
    clearLinkOffer();
    setOfferInfo(null);
    setOfferStatus("none");
    // The person chose this page; do not then leave it by ourselves.
    setAutoCancelled(true);
    setUsername(loginHint ?? "");
    setError(null);
    document.getElementById(step === "mfa" ? "totp-code" : "username")?.focus();
  };

  /**
   * Start a federated login.
   *
   * Three protocols, three shapes. OIDC and OAuth2 return a URL to navigate to;
   * SAML returns a POST-binding payload the browser has to submit as a form,
   * because that is what the binding is.
   *
   * Nothing is stored client-side beyond which completion endpoint to use when
   * the browser comes back, the start's `state` and, on a login hop, the hop
   * itself (#832): the `state` round-trips through the provider (and is echoed
   * on a SAML or Apple handoff), and the nonce and PKCE verifier never leave
   * the server. The stored `state` is only *compared* — it binds the hop to
   * this start (#835, D-N29). The hop is what lets `SsoCallbackPage` resume the
   * relying party's authorization request instead of ending on the dashboard;
   * `return_to` is the value `sanitizeReturnTo` already accepted, re-validated
   * once more here and again when it is read back.
   */
  const handleSsoSelect = async (
    provider: PublicFederationProvider,
  ): Promise<boolean> => {
    setError(null);
    setSsoBusyId(provider.id);
    const body = {
      org_slug: orgTenantData.orgSlug.trim(),
      ...(orgTenantData.tenantSlug.trim()
        ? { tenant_slug: orgTenantData.tenantSlug.trim() }
        : {}),
      federation_config_id: provider.id,
      redirect_uri: ssoCallbackUrl(),
      // #838 — only sent when true, so an ordinary sign-in's body is unchanged.
      ...(freshAuthRequired ? { reauthenticate: true } : {}),
    };
    const hopReturnTo = sanitizeReturnTo(returnTo);
    // Written once the start has answered and before the browser leaves, so
    // the record carries the start's own `state` (SAML: its `relay_state`):
    // the callback resumes the hop only when it comes back with that value
    // (#835, D-N29), and a start that failed leaves no record behind.
    const remember = (state: string | undefined) =>
      rememberPendingSso({
        protocol: provider.protocol,
        displayName: provider.display_name,
        ...(state ? { state } : {}),
        ...(hopReturnTo
          ? {
              hop: {
                returnTo: hopReturnTo,
                ...(requiredAcr ? { acr: requiredAcr } : {}),
                ...(requestedLocale ? { uiLocale: requestedLocale } : {}),
                ...(displayMode ? { display: displayMode } : {}),
                ...(loginHint ? { loginHint } : {}),
              },
            }
          : {}),
      });
    try {
      if (provider.protocol === "Saml") {
        const saml = await ssoLoginService.startSaml(body);
        remember(saml.relay_state);
        submitSamlAuthnRequest(saml);
        return true;
      }
      const start =
        provider.protocol === "OAuth2"
          ? await ssoLoginService.startOauth2(body)
          : await ssoLoginService.startOidc(body);
      remember(start.state);
      window.location.assign(start.authorize_url);
      return true;
    } catch (err) {
      setSsoBusyId(null);
      setError(
        getApiErrorMessage(
          err,
          format(m.ssoStartFailed, { provider: provider.display_name }),
        ),
      );
      return false;
    }
  };

  // G-B (W3.2) — the provider to start by itself, if any: the hint names a
  // loaded provider, the person has not declined, and nothing says we have been
  // here before. No match (unknown, disabled, other tenant, garbled) is simply
  // "no auto-redirect": the page is the ordinary one.
  const hintedProvider =
    idpHint !== null && providers
      ? (providers.find((p) => p.id.toLowerCase() === idpHint) ?? null)
      : null;
  const autoProvider =
    !autoSuppressed && !autoCancelled && !freshAuthRequired && offerStatus === "none"
      ? hintedProvider
      : null;
  // The provider just used cannot sign in to the existing account yet.
  const offeredProviders = offerInfo
    ? (providers ?? []).filter((p) =>
        offerInfo.federation_config_id
          ? p.id !== offerInfo.federation_config_id
          : p.display_name !== offerInfo.provider_name ||
            p.provider_kind !== offerInfo.provider_kind,
      )
    : (providers ?? []);
  // On a re-authentication hop the hinted provider is highlighted, not started.
  const suggestedProviderId = freshAuthRequired ? (hintedProvider?.id ?? null) : null;
  const autoPending = autoProvider !== null && !loopBlocked;
  const autoProviderId = autoPending ? autoProvider.id : null;

  useEffect(() => {
    if (!autoProvider || autoStarted.current) return;
    const timer = window.setTimeout(() => {
      if (autoStarted.current) return;
      autoStarted.current = true;
      // Recorded before navigating away so Back from the provider lands on a
      // page that does not repeat it.
      markAutoRedirect(autoProvider.id.toLowerCase());
      void handleSsoSelect(autoProvider).then((started) => {
        // A start that failed shows the ordinary page with its error banner.
        if (!started) setAutoCancelled(true);
      });
    }, autoRedirectDelayMs());
    return () => window.clearTimeout(timer);
    // Keyed on the provider's id: `autoProvider` is a new object per
    // `providers` array, and re-arming on identity would restart the delay.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoProviderId]);

  const handleOrgTenantSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    // The tenant is optional now: omitting it signs in at organization level,
    // which is where organization-level principals live. A tenant user who
    // omits it is simply not found there, and gets the same generic failure as
    // a wrong password — so the field can be blank without the form having to
    // know which kind of user is typing into it.
    if (!orgTenantData.orgSlug.trim()) {
      setError(m.orgSlugRequired);
      return;
    }
    // Fire-and-forget: the credentials step renders immediately and the
    // buttons appear when the answer arrives. Blocking the step transition on
    // a network call would make every password login wait for federation.
    void loadProviders(orgTenantData.orgSlug, orgTenantData.tenantSlug);
    setStep("credentials");
  };

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!username.trim() || !password.trim()) {
      setError(m.credentialsRequired);
      return;
    }

    setIsLoading(true);
    try {
      // Try OPAQUE first, fall back to password login when the tenant does not
      // offer it. This order is what makes OPAQUE actually get used: the
      // reverse — password first, OPAQUE only when refused — would mean a
      // tenant on `opaque_mode: optional` never sees a single OPAQUE login from
      // the browser, which is the mode operators run during a migration.
      //
      // The probe is not cached. One extra 404 per sign-in attempt is nothing
      // (people log in rarely), and caching it would add both a staleness bug
      // when an operator enables OPAQUE and a place for an attacker to force a
      // downgrade.
      //
      // Note what is absent compared to the SRP version this replaces: a
      // server-proof mismatch branch. SRP needed one because the client had to
      // check `M2` itself, and an endpoint that failed the check had to be
      // refused *without* retrying over the password path — otherwise the
      // fallback handed that same endpoint the plaintext. RFC 9807's AKE
      // authenticates the server during the handshake, so that failure mode
      // and the branch guarding it are both gone.
      let data: LoginResponse;
      try {
        const outcome = await loginOpaque({
          usernameOrEmail: username,
          password,
          orgSlug: orgTenantData.orgSlug,
          tenantSlug: orgTenantData.tenantSlug,
        });
        data = outcome.data as LoginResponse;
      } catch (opaqueErr) {
        // Three things fall through to the password endpoint, and nothing else:
        // a tenant that does not offer OPAQUE, a browser that cannot perform
        // it, and — under `optional` only — an exchange that did not complete.
        //
        // That third case is the whole of `optional` mode. Every account has no
        // registration record the moment an operator turns OPAQUE on, and they
        // acquire one only as they next set a password; until then the server
        // answers a decoy exchange, which is indistinguishable from a wrong
        // password by design so that this endpoint cannot enumerate who is
        // enrolled. Ending the attempt there locked out every existing user of
        // any tenant that enabled `optional`.
        //
        // Under `required` the exchange failure is never converted, so the
        // plaintext is never sent — and `/auth/login` refuses for the whole
        // tenant anyway, which is where the guarantee actually lives.
        const canRetryWithPassword =
          opaqueErr instanceof OpaqueNotOfferedError ||
          opaqueErr instanceof OpaqueExchangeFailedError;
        if (!canRetryWithPassword) throw opaqueErr;

        const response = await api.post<LoginResponse>("/api/v1/auth/login", {
          username,
          password,
          // Omitted entirely when blank, rather than sent as "". The server
          // reads "no tenant named" as "sign in at organization level"; an
          // empty string would be a slug lookup that cannot match.
          ...(orgTenantData.tenantSlug.trim()
            ? { tenant_slug: orgTenantData.tenantSlug.trim() }
            : {}),
          org_slug: orgTenantData.orgSlug,
        });
        data = response.data;
      }

      if (data.mfa_required) {
        setMfaChallengeToken(data.challenge_token ?? "");
        // C2: the server tells us which factors this user actually has. A
        // passkey button on an account with no registered credential would
        // start a ceremony that can only fail.
        setMfaMethods(data.available_methods ?? []);
        setStep("mfa");
        return;
      }

      // CQ-F31 / D-16: MFA setup required — navigate to the public
      // /auth/mfa-setup route with setup_token in the URL fragment (NOT
      // router state, which is lost on /profile/mfa's auth-guard redirect
      // and on refresh/bookmark — the dead-end this route replaces). This
      // happens when the user's account requires MFA but they haven't
      // enrolled yet (mfa_setup_required returned from backend).
      if (data.mfa_setup_required) {
        // M-4 (R-D): carry the pending `/oauth2/authorize` request through
        // forced setup, so a new user of an enforcing tenant who arrived via
        // a `browser_sso` client's login hop lands back in the relying
        // party once enrolment finishes, rather than in the admin UI.
        // Re-validated here rather than trusted from the state above, for
        // the same reason `resumeLoginHop` re-validates before it navigates.
        let setupUrl = "/auth/mfa-setup";
        const pendingReturnTo = sanitizeReturnTo(returnTo);
        if (pendingReturnTo) {
          setupUrl += `?return_to=${encodeURIComponent(pendingReturnTo)}`;
        }
        // B-03: the token goes in the fragment, so a reload logs none.
        setupUrl += `#setup_token=${encodeURIComponent(data.setup_token ?? "")}`;
        navigate(setupUrl);
        return;
      }

      if (data.user) {
        // CQ-F30: hydrate via the shared completeSignIn tail rather than
        // degrading to `permissions: []` when /auth/me comes back null —
        // that used to silently log the user in with no permissions.
        await completeSignIn();
      } else {
        setError(m.authenticationError);
        navigate("/login");
      }
    } catch (err) {
      if (err instanceof OpaqueUnsupportedError) {
        setError(`${m.opaqueUnsupported} (${err.what})`);
        return;
      }
      if (getApiErrorStatus(err) === 403) {
        // `opaque_required` is not a credential failure — the password may be
        // perfectly good, the tenant just refuses this route. Saying "invalid
        // credentials" here would send a user off to reset a password that
        // works. It is reachable when OPAQUE is required but this browser could
        // not complete the exchange.
        if (getApiErrorCode(err) === "opaque_required") {
          setError(m.opaqueRequired);
          return;
        }
        setError(m.securityRejected);
        return;
      }
      setError(getApiErrorMessage(err, m.invalidCredentials));
    } finally {
      setIsLoading(false);
    }
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (totpCode.length !== 6) {
      setError(m.totpLengthRequired);
      return;
    }

    setIsLoading(true);
    try {
      const response = await api.post<LoginResponse>("/api/v1/auth/mfa/verify", {
        challenge_token: mfaChallengeToken,
        totp_code: totpCode,
      });

      const data = response.data;
      if (data.user) {
        // CQ-F30: hydrate via the shared completeSignIn tail rather than
        // degrading to `permissions: []` when /auth/me comes back null.
        await completeSignIn();
      } else {
        setError(m.authenticationError);
        navigate("/login");
      }
    } catch (err) {
      if (getApiErrorStatus(err) === 403) {
        setError(m.securityRejected);
        return;
      }
      setError(getApiErrorMessage(err, m.invalidMfaCode));
    } finally {
      setIsLoading(false);
    }
  };

  const steps: LoginStep[] = ["org-tenant", "credentials", "mfa"];
  const currentIndex = steps.indexOf(step);

  const layoutClass = layoutClassFor(displayMode);

  const content = (
    <>
      {/* Step indicator */}
      <div className="flex items-center justify-center gap-2 mb-6">
        {steps.map((s, i) => (
          <div key={s} className="flex items-center gap-2">
            <div
              className={cn(
                "h-2 w-2 rounded-full transition-all duration-300",
                step === s
                  ? "bg-primary shadow-glow-cyan scale-125"
                  : currentIndex > i
                    ? "bg-primary/60"
                    : "bg-muted-foreground/30",
              )}
              aria-hidden="true"
            />
            {i < 2 && (
              <div
                className="h-px w-6 bg-muted-foreground/20"
                aria-hidden="true"
              />
            )}
          </div>
        ))}
      </div>

      <div>
        {/* Bootstrap success notice (?bootstrapped=1) */}
        {bootstrapNotice && (
          <div
            role="status"
            className="mb-4 flex items-start gap-2 rounded-md border border-primary/30 bg-primary/10 p-3 text-sm text-primary"
          >
            <span>{m.bootstrapNotice}</span>
          </div>
        )}

        {/* W4 (T1.6): the reauthentication loop guard. Rendered *instead* of
            the sign-in form — offering a fourth form for a destination that
            has already rejected three would be the loop, not a fix for it. */}
        {loopBlocked && (
          <div
            role="alert"
            className="mb-4 flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
          >
            <AlertCircle size={16} className="shrink-0 mt-0.5" />
            <span>{loopBlocked}</span>
          </div>
        )}

        {offerStatus === "loading" && (
          <div role="status" className="flex flex-col items-center gap-3 py-8">
            <Loader2
              size={28}
              className="animate-spin motion-reduce:animate-none text-primary"
              aria-hidden="true"
            />
            <p className="text-sm text-muted-foreground">{m.linkOfferLoading}</p>
          </div>
        )}
        {offerStatus === "failed" && (
          <div className="space-y-3">
            <p role="alert" className="text-sm text-destructive">
              {m.linkOfferLoadFailed}
            </p>
            <div className="flex gap-2">
              <Button
                type="button"
                autoFocus
                onClick={() => storedOffer && void loadOffer(storedOffer.offer)}
              >
                {m.linkOfferRetry}
              </Button>
              <Button type="button" variant="outline" onClick={declineOffer}>
                {m.linkOfferContinueWithout}
              </Button>
            </div>
          </div>
        )}
        {!loopBlocked && offerInfo && step !== "org-tenant" && (
          <LinkOfferPanel info={offerInfo} m={m} compact={step === "mfa"} onDecline={declineOffer} />
        )}

        {/* W3: reauthentication notice (?reauth=1) */}
        {!loopBlocked && reauthNotice && (
          <div
            role="status"
            className="mb-4 flex items-start gap-2 rounded-md border border-primary/30 bg-primary/10 p-3 text-sm text-primary"
          >
            <span>{reauthNotice}</span>
          </div>
        )}

        {/* Error banner */}
        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 mb-4 p-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
          >
            <AlertCircle size={16} className="shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {/* G-B: the relying party (or the client's default) chose a provider.
            A live region, so the announcement is not left to the focus move;
            the cancel control is a real button and takes focus, so a keyboard
            or screen-reader user can decline before the delay elapses. */}
        {autoPending && (
          <div className="py-6 text-center" data-testid="idp-auto-redirect">
            <div
              role="status"
              aria-live="polite"
              className="flex flex-col items-center gap-3"
            >
              <Loader2
                size={28}
                className="animate-spin motion-reduce:animate-none text-primary"
                aria-hidden="true"
              />
              <p className="text-sm text-muted-foreground">
                {format(m.ssoRedirecting, {
                  provider: autoProvider.display_name,
                })}
              </p>
            </div>
            <Button
              type="button"
              variant="ghost"
              className="mt-4"
              autoFocus
              onClick={() => {
                // #833 (F4-W3-11) — recorded like a start, so a reload does
                // not restart the countdown the person just declined.
                markAutoRedirect(autoProvider.id.toLowerCase());
                setAutoCancelled(true);
              }}
            >
              {m.ssoChooseAnother}
            </Button>
          </div>
        )}

        {/* Step 1: Org + Tenant */}
        {!loopBlocked && !autoPending && step === "org-tenant" &&
          (offerStatus === "none" || offerStatus === "shown") && (
          <form onSubmit={handleOrgTenantSubmit}>
            <fieldset>
              <legend className="text-lg font-semibold text-foreground mb-1">
                {m.workspaceLegend}
              </legend>
              <p className="text-sm text-muted-foreground mb-6">
                {m.workspaceHelp}
              </p>

              <div className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="org-slug">{m.orgSlugLabel}</Label>
                  <Input
                    id="org-slug"
                    type="text"
                    placeholder={m.orgSlugPlaceholder}
                    value={orgTenantData.orgSlug}
                    onChange={(e) =>
                      setOrgTenantData((d) => ({
                        ...d,
                        orgSlug: e.target.value,
                      }))
                    }
                    autoComplete="organization"
                    autoFocus
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="tenant-slug">
                    {m.tenantSlugLabel}{" "}
                    <span className="text-muted-foreground font-normal">
                      {m.optionalSuffix}
                    </span>
                  </Label>
                  <Input
                    id="tenant-slug"
                    type="text"
                    placeholder={m.tenantSlugPlaceholder}
                    value={orgTenantData.tenantSlug}
                    onChange={(e) =>
                      setOrgTenantData((d) => ({
                        ...d,
                        tenantSlug: e.target.value,
                      }))
                    }
                    autoComplete="off"
                    aria-describedby="tenant-slug-help"
                  />
                  <p
                    id="tenant-slug-help"
                    className="text-xs text-muted-foreground"
                  >
                    {m.tenantSlugHelp}
                  </p>
                </div>
              </div>

              <Button id="login-workspace-submit" type="submit" className="w-full mt-6">
                {m.continueAction}
                <ChevronRight size={16} aria-hidden="true" />
              </Button>
            </fieldset>
          </form>
        )}

        {/* Step 2: Credentials */}
        {!loopBlocked && !autoPending && step === "credentials" &&
          offerStatus !== "loading" && offerStatus !== "failed" && (
          <form onSubmit={handleCredentialsSubmit}>
            <div className="mb-6">
              <h2 className="text-lg font-semibold text-foreground mb-1">
                {m.signInHeading}
              </h2>
              <p className="text-sm text-muted-foreground">
                {m.workspaceSummaryLabel}{" "}
                <span className="text-primary font-mono text-xs">
                  {orgTenantData.tenantSlug.trim()
                    ? `${orgTenantData.orgSlug}/${orgTenantData.tenantSlug}`
                    : `${orgTenantData.orgSlug} ${m.organizationScopeSuffix}`}
                </span>
              </p>
            </div>

            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="username">{m.usernameLabel}</Label>
                <Input
                  id="username"
                  type="text"
                  placeholder={m.usernamePlaceholder}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  // C2: the `webauthn` token is what makes conditional
                  // mediation surface saved passkeys in this field's autofill
                  // list. Harmless where unsupported -- browsers ignore
                  // autocomplete tokens they do not know.
                  autoComplete={passkeySupported ? "username webauthn" : "username"}
                  autoFocus={!offerInfo}
                  required
                />
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label htmlFor="password">{m.passwordLabel}</Label>
                  <Link
                    to={{
                      pathname: "/auth/forgot-password",
                      search: new URLSearchParams({
                        ...(orgTenantData.orgSlug.trim()
                          ? { org: orgTenantData.orgSlug.trim() }
                          : {}),
                        ...(orgTenantData.tenantSlug.trim()
                          ? { tenant: orgTenantData.tenantSlug.trim() }
                          : {}),
                      }).toString(),
                    }}
                    className="text-xs text-primary hover:underline"
                  >
                    {m.forgotPassword}
                  </Link>
                </div>
                <Input
                  id="password"
                  type="password"
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
            </div>

            <div className="flex gap-3 mt-6">
              {/* With an offer the workspace is the offer's: no way back. */}
              {!offerInfo && (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setStep("org-tenant");
                    setError(null);
                  }}
                  className="flex-1"
                >
                  {m.backAction}
                </Button>
              )}
              {/*
                RFC 6749 §4.1.2.1 / OIDC Core §3.1.2.6 — refusing is a protocol
                outcome and needs somewhere to be expressed.

                Rendered only when `returnTo` names a pending authorization
                request. On an ordinary sign-in there is nothing to decline and
                nobody to tell, so the button would be a second, quieter "Back".

                It navigates rather than calling an API: the destination is
                `/oauth2/authorize`, the server's route and not this
                application's, exactly as the success path at `resume` does. The
                marker is appended to the value `sanitizeReturnTo` returned, so
                what is navigated to is the validated string plus one parameter
                this page controls — never a URL assembled from the query.
              */}
              {returnTo && (
                <Button
                  id="login-decline"
                  type="button"
                  variant="outline"
                  className="flex-1"
                  disabled={isLoading}
                  onClick={() => {
                    const target = sanitizeReturnTo(returnTo);
                    if (!target) return;
                    clearReauthAttempts(target);
                    window.location.assign(
                      `${target}${target.includes("?") ? "&" : "?"}axiam_user_declined=1`,
                    );
                  }}
                >
                  {m.cancelAuthorizationAction}
                </Button>
              )}
              <Button id="login-credentials-submit" type="submit" className="flex-1" disabled={isLoading}>
                {isLoading ? (
                  <>
                    <Loader2
                      size={16}
                      className="animate-spin"
                      aria-hidden="true"
                    />
                    {m.signingIn}
                  </>
                ) : offerInfo ? (
                  format(m.linkOfferSubmit, { provider: offerInfo.provider_name })
                ) : (
                  m.signInAction
                )}
              </Button>
            </div>
          
            {/* Federated sign-in. Rendered only once the providers endpoint has
                answered *and* returned something: a "no providers" empty state
                on a page whose password form works would be noise, and one
                shown before we have asked would be a claim we cannot support.
                The skeleton reserves the same height so the layout does not
                jump when the answer arrives. */}
            {providersLoading && (
              <div className="mt-6" aria-hidden="true">
                <div className="flex items-center gap-3 my-5">
                  <span className="h-px flex-1 bg-border" />
                  <span className="text-xs uppercase tracking-wide text-muted-foreground">
                    {m.orSeparator}
                  </span>
                  <span className="h-px flex-1 bg-border" />
                </div>
                <div className="h-10 w-full animate-pulse rounded-md bg-white/5" />
              </div>
            )}
            {!providersLoading && offeredProviders.length > 0 && (
              <div className="mt-6">
                <div className="flex items-center gap-3 my-5" aria-hidden="true">
                  <span className="h-px flex-1 bg-border" />
                  <span className="text-xs uppercase tracking-wide text-muted-foreground">
                    {m.orSeparator}
                  </span>
                  <span className="h-px flex-1 bg-border" />
                </div>
                <ul className="space-y-2 list-none p-0 m-0">
                  {offeredProviders.map((p) => (
                    <li key={p.id}>
                      <ProviderSignInButton
                        provider={p}
                        onSelect={handleSsoSelect}
                        busy={ssoBusyId === p.id}
                        suggested={p.id === suggestedProviderId}
                        disabled={
                          isLoading || passkeyBusy || ssoBusyId !== null
                        }
                      />
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {passkeySupported && (
              <>
                <div className="flex items-center gap-3 my-5" aria-hidden="true">
                  <span className="h-px flex-1 bg-border" />
                  <span className="text-xs uppercase tracking-wide text-muted-foreground">
                    {m.orSeparator}
                  </span>
                  <span className="h-px flex-1 bg-border" />
                </div>
                {/* Fallback ordering (C2): passkey first where the browser can
                    do it, then password, then TOTP at the second-factor step.
                    `type="button"` matters -- inside the credentials <form>,
                    a default-type button would submit the password flow. */}
                <Button
                  type="button"
                  variant="outline"
                  className="w-full"
                  onClick={handleDiscoverablePasskey}
                  disabled={passkeyBusy || isLoading}
                >
                  {passkeyBusy ? (
                    <>
                      <Loader2 size={16} className="animate-spin" aria-hidden="true" />
                      {m.waitingForDevice}
                    </>
                  ) : (
                    <>
                      <Fingerprint size={16} aria-hidden="true" />
                      {m.passkeySignIn}
                    </>
                  )}
                </Button>
              </>
            )}
          </form>
        )}

        {/* Step 3: MFA */}
        {!loopBlocked && !autoPending && step === "mfa" && (
          <form onSubmit={handleMfaSubmit}>
            <div className="flex flex-col items-center mb-6">
              <div className="h-12 w-12 rounded-full bg-primary/10 border border-primary/30 flex items-center justify-center mb-3 shadow-glow-cyan">
                <KeyRound size={22} className="text-primary" />
              </div>
              <h2 className="text-lg font-semibold text-foreground">
                {m.mfaHeading}
              </h2>
              <p className="text-sm text-muted-foreground text-center mt-1">
                {m.mfaPrompt}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="totp-code">{m.mfaCodeLabel}</Label>
              <Input
                id="totp-code"
                type="text"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                placeholder="000000"
                value={totpCode}
                onChange={(e) =>
                  setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))
                }
                autoFocus
                autoComplete="one-time-code"
                className="text-center text-2xl tracking-[0.5em] font-mono"
                required
              />
            </div>

            {/* C2: WebAuthn as a second factor. Shown only when the server's
                challenge says this account actually has a passkey or security
                key registered -- otherwise the button starts a ceremony that
                can only fail. TOTP stays the default (it is focused above), so
                this is an addition to the fallback chain, not a reordering of
                it: passkey -> TOTP -> recovery. */}
            {passkeySupported &&
              mfaMethods.some((m) => {
                const k = m.toLowerCase();
                return k.includes("passkey") || k.includes("security") || k.includes("webauthn");
              }) && (
                <div className="mt-5">
                  <Button
                    type="button"
                    variant="outline"
                    className="w-full"
                    onClick={() => runMfaPasskey(mfaChallengeToken)}
                    disabled={passkeyBusy || isLoading}
                  >
                    {passkeyBusy ? (
                      <>
                        <Loader2 size={16} className="animate-spin" aria-hidden="true" />
                        {m.waitingForDevice}
                      </>
                    ) : (
                      <>
                        <Fingerprint size={16} aria-hidden="true" />
                        {m.mfaPasskeyAction}
                      </>
                    )}
                  </Button>
                </div>
              )}

            <div className="flex gap-3 mt-6">
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setStep("credentials");
                  setError(null);
                  setTotpCode("");
                }}
                className="flex-1"
              >
                {m.backAction}
              </Button>
              <Button id="login-mfa-submit" type="submit" className="flex-1" disabled={isLoading}>
                {isLoading ? (
                  <>
                    <Loader2
                      size={16}
                      className="animate-spin"
                      aria-hidden="true"
                    />
                    {m.verifying}
                  </>
                ) : (
                  m.verifyAction
                )}
              </Button>
            </div>
          </form>
        )}
      </div>
    </>
  );

  // W5 (plan §4.6) — the layout the relying party asked for, as a class name
  // this file chose from a fixed list. `display` is never rendered as text and
  // never reaches `className` as its own value: `layoutClassFor` maps `popup`
  // to a compact card and everything else to `""`.
  //
  // The wrapper element exists **only** when a layout was asked for. A `<div
  // class="">` that was always there would be markup no client sees today, and
  // invariant 4 for this wave is that a client on the `ignore` lane — which is
  // forwarded no `display` at all — renders the page byte for byte as before.
  if (linkOfferEnd.view) return linkOfferEnd.view;

  return (
    <PublicLayout>
      {layoutClass ? <div className={layoutClass}>{content}</div> : content}
    </PublicLayout>
  );
}
