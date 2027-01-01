import { useEffect, useRef, useState, useLayoutEffect } from "react";
import { useNavigate, useParams, useSearchParams, Link } from "react-router";
import { AlertCircle, Loader2 } from "lucide-react";

import { PublicLayout } from "@/components/layout/PublicLayout";
import { Button } from "@/components/ui/button";
import {
  fetchCurrentUser,
  withReachableTenantSelected,
} from "@/lib/fetchCurrentUser";
import { getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { useSecondFactor } from "@/components/auth/useSecondFactor";
import { useLinkOfferEnd } from "@/components/federation/useLinkOfferEnd";
import {
  parseOfferToken,
  rememberLinkOffer,
} from "@/services/linkOffer";
import {
  HANDOFF_QUERY_PARAM,
  clearAutoRedirect,
  hopForCallback,
  loginHopRetryPath,
  providerAnswer,
  ssoLoginService,
  takePendingSso,
  type SsoLoginHop,
} from "@/services/ssoLogin";
import { useAuthStore } from "@/stores/auth";
import {
  federationLinksService,
  isManagedRefusal,
  MANAGED_ACCOUNT_MESSAGE,
  takePendingLink,
  takePendingStepUp,
  type StepUpAction,
} from "@/services/federationLinks";
import {
  finishStepUp,
  stepUpReasonMessage,
  type StepUpOutcome,
} from "@/services/federationStepUp";
import type { FactorProof } from "@/services/factorProof";

/**
 * Where the browser lands after an identity provider is done with it.
 *
 * One route, three arrivals, because the provider decides which one happens and
 * the SPA has to handle whichever it gets:
 *
 * 1. **`?code=…&state=…`** — an OIDC or OAuth2 redirect. The SPA posts them to
 *    the matching completion endpoint **same-origin**, which is what lets that
 *    response set `SameSite=Strict` session cookies.
 * 2. **`?axiam_handoff=…`** — a SAML assertion or Apple's `form_post` came back
 *    cross-site to an AXIAM server endpoint, which could not set those cookies,
 *    so it minted a 60-second single-use code and redirected here with it. The
 *    SPA exchanges it same-origin. See
 *    `claude_dev/federation-sso-login-design.md` §5.2.
 * 3. **`?error=…`** — the user cancelled, or the provider refused.
 *
 * Every failure gets a sentence of its own. "Sign-in failed" on a blank page is
 * the outcome this route exists to avoid: a person who cancelled at Google, one
 * whose ten-minute state row expired, and one whose GitHub email is unverified
 * need three different next actions.
 *
 * **A step-up** (H-134) returns here too: a new sign-in at a linked provider,
 * started to confirm a change to the linked providers. It is recognised by the
 * `state` its pending action stored. A signed-in browser arriving with no
 * pending record of any kind is told so and nothing is sent.
 *
 * **Back to the relying party** (#832, F4-W3-01). A sign-in started from a
 * login hop — by the `idp` auto-redirect or by a button on a hop page — carries
 * the hop in the pending record. On success the page resumes it through
 * `resumeLoginHop`, the same tail the password path uses, which re-validates
 * `return_to` at the moment it navigates; without a hop it goes to the
 * dashboard as before. On failure "Back to sign in" returns to the hop's
 * `/login` with `return_to` and its presentation, and never with `idp`.
 *
 * **Only for its own callback** (#835, D-N29). The record keeps the start's
 * `state`, and the hop is used only when this arrival carries the same value —
 * the provider's redirect does, and the server echoes it beside a handoff code
 * or a form-post error. A mismatched or missing `state` ends on the dashboard
 * (or a bare `/login` on failure).
 *
 * **Which provider answered** (T-65). Each provider returns to a path of its
 * own, `/auth/sso/callback/<provider id>`. The page passes that id and the
 * `iss` parameter on with the code; the server compares them and redeems a code
 * only at the provider that sent it.
 */
export function SsoCallbackPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { configId } = useParams();
  const { setUser } = useAuthStore();
  const linkOfferEnd = useLinkOfferEnd({ navigateOptions: { replace: true } });
  const [error, setError] = useState<string | null>(null);
  // The hop this sign-in was started from, for the failure link. State rather
  // than a ref so the link renders with it; set once, from the pending record.
  const [hop, setHop] = useState<SsoLoginHop | undefined>(undefined);
  // React 18 StrictMode mounts effects twice in development, and every
  // credential this route consumes is single-use — a second attempt would
  // always fail and would report *that* failure to the user.
  const started = useRef(false);
  // Set when this arrival completes a profile link rather than a sign-in, so a
  // failure offers the way back to the profile instead of to the sign-in page.
  const [isLinkArrival, setIsLinkArrival] = useState(false);
  const [isStepUp, setIsStepUp] = useState(false);
  // A failed step-up worth another try: the action to offer again.
  const [retry, setRetry] = useState<StepUpAction | null>(null);
  // TA-30: the change also needs a second factor; the token is not spent yet.
  const [factorAsked, setFactorAsked] = useState<
    ((proof: FactorProof) => Promise<void>) | null
  >(null);
  // Focus moves to the failure, which is all the page then has to say.
  const errorRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (error) errorRef.current?.focus();
  }, [error]);

  useEffect(() => {
    if (started.current) return;
    started.current = true;

    // A link offer is a token: out of the address bar before anything else,
    // whatever this arrival turns out to be.
    if (searchParams.has(LINK_OFFER_PARAM)) {
      window.history.replaceState(null, "", window.location.pathname);
    }

    // H-134 — a step-up started from Profile. The pending action is removed by
    // this read, so a reload or a second arrival cannot run it again.
    const pendingStepUp = takePendingStepUp(searchParams.get("state"));
    if (pendingStepUp) {
      const confirm = async () => {
        window.history.replaceState(null, "", window.location.pathname);
        setIsLinkArrival(true);
        setIsStepUp(true);
        const settle = (outcome: StepUpOutcome) => {
          setFactorAsked(null);
          if (outcome.kind === "offer") {
            linkOfferEnd.settle(outcome.result, null);
          } else if (outcome.kind === "link") {
            window.location.assign(outcome.authorizeUrl);
          } else if (outcome.kind === "factors") {
            navigate("/profile/mfa", { replace: true });
          } else if (outcome.kind === "second_factor") {
            const { submit } = outcome;
            setFactorAsked(() => async (proof: FactorProof) => settle(await submit(proof)));
          } else if (outcome.kind === "unlinked") {
            navigate("/profile", {
              replace: true,
              state: { unlinkedProvider: outcome.providerName },
            });
          } else {
            setRetry(outcome.canRetry ? pendingStepUp.action : null);
            setError(outcome.message);
          }
        };
        settle(await finishStepUp(pendingStepUp, searchParams, configId));
      };
      void confirm();
      return;
    }

    // U-2b — a link started from Profile returns here too. Only an arrival
    // carrying the very `state` that link stored is completed as a link; the
    // server additionally binds that state to the account that started it.
    const pendingLink = takePendingLink(searchParams.get("state"));
    if (pendingLink) {
      const completeLink = async () => {
        window.history.replaceState(null, "", window.location.pathname);
        setIsLinkArrival(true);
        const idpError = searchParams.get("error");
        if (idpError) {
          setError(errorMessageFor(idpError, pendingLink.providerName));
          return;
        }
        const code = searchParams.get("code");
        if (!code) {
          setError("This link response is incomplete. Start again from your profile.");
          return;
        }
        try {
          const result = await federationLinksService.complete(
            pendingLink.state,
            code,
            providerAnswer(searchParams, configId),
          );
          navigate("/profile", {
            replace: true,
            state: {
              linkedProvider: result.link.provider_name,
              linkedAccount: result.link.external_account,
              alreadyLinked: result.already_linked,
            },
          });
        } catch (err) {
          setError(linkCompletionMessage(err, pendingLink.providerName));
        }
      };
      void completeLink();
      return;
    }

    const pending = takePendingSso();
    // Signed in, nothing pending and no handoff: an answer nobody here is
    // waiting for (a reloaded or replayed return). Send nothing.
    if (!pending && useAuthStore.getState().isAuthenticated && !searchParams.get(HANDOFF_QUERY_PARAM)) {
      const refuse = async () => {
        window.history.replaceState(null, "", window.location.pathname);
        setIsLinkArrival(true);
        setError(NOTHING_PENDING);
      };
      void refuse();
      return;
    }
    const providerName = pending?.displayName ?? "your identity provider";
    // #835 (D-N29) — the hop belongs to the sign-in that stored it, and only
    // that sign-in's callback (same `state`) may resume it or offer it again.
    // Any other arrival — a foreign callback driven into this tab, or a stale
    // one — completes as an ordinary sign-in. The record is gone either way.
    const hop = hopForCallback(pending, searchParams.get("state"));

    const finish = async () => {
      setHop(hop);
      // Strip the credential from the address bar before anything else. It is
      // spent either way, but a code sitting in browser history and in the
      // `Referer` of every subsequent request is worth one line to avoid.
      const clean = () =>
        window.history.replaceState(null, "", window.location.pathname);

      /**
       * Keep the offer for after the sign-in, and go to the sign-in page with
       * the hop (never `idp`). `false` when there is no offer to keep.
       */
      const offerLink = (raw: unknown) => {
        const offer = parseOfferToken(raw);
        if (!offer || !rememberLinkOffer(offer, hop, pending?.displayName)) return false;
        navigate(loginHopRetryPath(hop), { replace: true });
        return true;
      };

      const idpError = searchParams.get("error");
      if (idpError) {
        clean();
        // SAML and Apple return cross-site with the offer in the URL. It is
        // used only when this arrival is the answer to a sign-in started here.
        if (idpError === "account_exists") {
          const mine = !!pending?.state && pending.state === searchParams.get("state");
          if (mine && offerLink(searchParams.get(LINK_OFFER_PARAM))) return;
          setError(notLinkedMessage(providerName));
          return;
        }
        setError(errorMessageFor(idpError, providerName));
        return;
      }

      const handoff = searchParams.get(HANDOFF_QUERY_PARAM);
      const code = searchParams.get("code");
      const state = searchParams.get("state");

      try {
        if (handoff) {
          clean();
          await ssoLoginService.completeHandoff(handoff);
        } else if (code && state) {
          clean();
          // Which endpoint verifies this depends on how AXIAM authenticated
          // the provider, which the redirect itself does not say. The pending
          // record is how the SPA knows; OIDC is the fallback because it is
          // both the common case and the one that existed first.
          const answer = providerAnswer(searchParams, configId);
          await (pending?.protocol === "OAuth2"
            ? ssoLoginService.completeOauth2(state, code, answer)
            : ssoLoginService.completeOidc(state, code, answer));
        } else {
          setError(
            "This sign-in link is incomplete. Start again from the sign-in page.",
          );
          return;
        }
      } catch (err) {
        if (getApiErrorStatus(err) === 409 && offerLink(linkOfferOf(err))) return;
        setError(completionMessage(err, providerName));
        return;
      }

      // The session cookies are set; hydrate the store the same way every
      // other sign-in path does.
      const hydrated = await fetchCurrentUser();
      if (!hydrated) {
        setError("Signed in, but your account could not be loaded.");
        return;
      }
      clearAutoRedirect();
      setUser(await withReachableTenantSelected(hydrated));
      // Resume the authorization request this sign-in was for, if there was
      // one; the dashboard otherwise. `resumeLoginHop` re-validates the value.
      // A stored link offer is redeemed first.
      await linkOfferEnd.finish(hop?.returnTo ?? null);
    };

    void finish();
    // Deliberately once per mount: every value read here is single-use.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (linkOfferEnd.view) return linkOfferEnd.view;

  if (factorAsked) {
    return (
      <PublicLayout>
        <SecondFactorForm onProof={factorAsked} />
      </PublicLayout>
    );
  }

  if (!error) {
    return (
      <PublicLayout>
        <div
          className="flex flex-col items-center gap-3 py-8"
          role="status"
          aria-live="polite"
        >
          <Loader2 size={28} className="animate-spin text-primary" aria-hidden="true" />
          <p className="text-sm text-muted-foreground">
            {isStepUp ? "Confirming your sign-in\u2026" : "Completing sign-in\u2026"}
          </p>
        </div>
      </PublicLayout>
    );
  }

  return (
    <PublicLayout>
      <div
        ref={errorRef}
        tabIndex={-1}
        role="alert"
        className="mb-4 flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
      >
        <AlertCircle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>{error}</span>
      </div>
      {retry && (
        <Button asChild className="mb-2 w-full">
          <Link
            to={retry.kind === "factors" ? "/profile/mfa" : "/profile"}
            state={{ retryStepUp: retry }}
          >
            Try again
          </Link>
        </Button>
      )}
      <Button asChild className="w-full" variant={retry ? "outline" : "default"}>
        {isLinkArrival ? (
          <Link to="/profile">Back to your profile</Link>
        ) : (
          <Link to={loginHopRetryPath(hop)}>Back to sign in</Link>
        )}
      </Button>
    </PublicLayout>
  );
}

/** Asks for the second factor a change of the linked providers needs (TA-30). */
function SecondFactorForm({ onProof }: { onProof: (proof: FactorProof) => Promise<void> }) {
  const factor = useSecondFactor({ id: "step_up_second_factor" });
  const [failure, setFailure] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  return (
    <form
      className="space-y-3"
      onSubmit={async (e) => {
        e.preventDefault();
        setFailure(null);
        setSending(true);
        try {
          const proof = await factor.collect();
          if (proof) await onProof(proof);
        } catch (err) {
          setFailure(factor.failure(err) ?? getApiErrorMessage(err));
        } finally {
          setSending(false);
        }
      }}
    >
      <p role="status" className="text-sm text-foreground">
        Your account has a second factor. Confirm this change with it.
      </p>
      {factor.field}
      {failure && (
        <p role="alert" className="text-sm text-destructive">
          {failure}
        </p>
      )}
      <Button type="submit" className="w-full" disabled={sending || !factor.needed}>
        Confirm
      </Button>
      <Button asChild className="w-full" variant="outline">
        <Link to="/profile">Back to your profile</Link>
      </Button>
    </form>
  );
}

/**
 * Turn a provider's OAuth error code into something a person can act on.
 *
 * The codes are RFC 6749 §4.1.2.1 plus each provider's own additions. Only the
 * ones with a distinct user action are named; the rest fall through to a
 * message that at least says which provider refused.
 */
function errorMessageFor(code: string, providerName: string): string {
  // A step-up's refusal that arrived without its pending action.
  const reason = stepUpReasonMessage(code, providerName);
  if (reason) return reason;
  switch (code) {
    case "access_denied":
    case "user_cancelled_authorize":
      return `Sign-in with ${providerName} was cancelled. You can try again, or sign in with your password.`;
    case "consent_required":
    case "interaction_required":
    case "login_required":
      return `${providerName} needs you to sign in there first, then try again.`;
    case "temporarily_unavailable":
    case "server_error":
      return `${providerName} could not complete the sign-in. Try again shortly.`;
    case "invalid_scope":
    case "unauthorized_client":
    case "invalid_client":
      return `This ${providerName} sign-in is not configured correctly. Ask an administrator to check the federation settings.`;
    case "provider_mismatch":
      return `This answer did not come from ${providerName}, so it was not used. Start again from the sign-in page.`;
    default:
      return `${providerName} refused the sign-in (${code}).`;
  }
}

/** The query parameter a cross-site return carries a link offer in. */
const LINK_OFFER_PARAM = "axiam_link_offer";

/** The offer a `409` from a completion call may carry. */
function linkOfferOf(err: unknown): unknown {
  return (err as { response?: { data?: { link_offer?: unknown } } } | null)?.response?.data
    ?.link_offer;
}

/** A provider identity whose address belongs to an account without the link. */
function notLinkedMessage(providerName: string): string {
  return `This account is not linked to ${providerName}. Sign in with your password and link it from your profile, or ask your administrator.`;
}

const NOTHING_PENDING =
  "Nothing in this tab is waiting for this answer, so nothing was done. Check your profile and start again if the change is missing.";

/** The message for a failure on AXIAM's own completion call. */
function completionMessage(err: unknown, providerName: string): string {
  if (getApiErrorStatus(err) === 409) {
    // The provider vouched for an email that already belongs to a local
    // account which is not linked to it. Not a generic failure: the person has
    // a way forward, and it is not "try again".
    return notLinkedMessage(providerName);
  }
  if (getApiErrorStatus(err) === 401) {
    // The single-use state or handoff row was missing or expired — which is
    // one message, because the server deliberately does not distinguish them,
    // and because the user's action is the same either way.
    //
    // The server's own reason is preferred when it has one: an unverified
    // GitHub email also arrives as a 401, and "verify your email at GitHub" is
    // a very different next step from "start again".
    return getApiErrorMessage(
      err,
      `This sign-in has expired or was already used. Start again from the sign-in page.`,
    );
  }
  return getApiErrorMessage(
    err,
    `Could not complete sign-in with ${providerName}. Please try again.`,
  );
}

/** The message for a failure completing a profile link (U-2b). */
function linkCompletionMessage(err: unknown, providerName: string): string {
  if (isManagedRefusal(err)) return MANAGED_ACCOUNT_MESSAGE;
  const status = getApiErrorStatus(err);
  if (status === 409) {
    return `This ${providerName} account is already linked to another account. Sign in to that account and unlink it first, or ask your administrator.`;
  }
  if (status === 401) {
    return `This link has expired, was already used, or was started by another session. Start again from your profile.`;
  }
  return getApiErrorMessage(err, `Could not link ${providerName}. Please try again.`);
}
