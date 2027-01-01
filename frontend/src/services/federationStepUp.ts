import {
  getApiErrorCode,
  getApiErrorMessage,
  getApiErrorReasonCode,
  getApiErrorStatus,
  getApiServerMessage,
} from "@/lib/apiError";
import {
  clearInvitation,
  federationLinksService,
  isManagedRefusal,
  MANAGED_ACCOUNT_MESSAGE,
  peekInvitation,
  rememberPendingLink,
  type MyFederationLinks,
  type PendingStepUp,
  type StepUpAction,
} from "@/services/federationLinks";
import {
  clearLinkOffer,
  finishWithLinkOffer,
  readLinkOffer,
  type LinkOfferResult,
} from "@/services/linkOffer";
import {
  asksForSecondFactor,
  holdStepUpToken,
  type AccountProof,
  type FactorProof,
} from "@/services/factorProof";
import { messagesFor, format, resolveLocale } from "@/i18n";
import { providerAnswer, ssoCallbackUrl, type ProviderAnswer } from "@/services/ssoLogin";

/**
 * The return leg of a step-up (H-134): confirm the new sign-in, then carry out
 * the pending action with the token. The token lives in a local variable only.
 */

export type StepUpOutcome =
  /** A link was started: leave for the provider being linked. */
  | { kind: "link"; authorizeUrl: string }
  | { kind: "unlinked"; providerName: string }
  | { kind: "offer"; result: LinkOfferResult }
  /** The token is held for the MFA page, which makes the change (TA-30). */
  | { kind: "factors" }
  /** The account has a second factor: `submit` repeats the change with it. */
  | { kind: "second_factor"; submit: (proof: FactorProof) => Promise<StepUpOutcome> }
  | { kind: "failed"; message: string; canRetry: boolean };

/** The `reason_code`s of a refused step-up, in our words. */
export function stepUpReasonMessage(code: string, providerName: string): string | undefined {
  switch (code) {
    case "another_identity":
      return `You signed in at ${providerName} with another account than the one linked here. Nothing was changed. Try again with the linked account.`;
    case "provider_cannot_prove_sign_in":
      return `${providerName} cannot confirm that you signed in just now. Use another provider that is linked to this account.`;
    case "sign_in_time_missing":
      return `${providerName} did not say when you signed in, so this change cannot be confirmed with it. Use another linked provider, or ask your administrator to help you set a password.`;
    case "sign_in_too_old":
      return `${providerName} used an earlier sign-in. Sign out there and try again.`;
    default:
      return undefined;
  }
}

/** An `?error=` on a step-up return. The parameter itself is never shown. */
function returnErrorMessage(code: string, providerName: string): string {
  switch (code) {
    case "access_denied":
    case "user_cancelled_authorize":
      return `Confirming with ${providerName} was cancelled. Nothing was changed.`;
    case "consent_required":
    case "interaction_required":
    case "login_required":
      return `${providerName} needs you to sign in there first, then try again.`;
    default:
      return (
        stepUpReasonMessage(code, providerName) ??
        `${providerName} could not confirm your sign-in. Nothing was changed.`
      );
  }
}

/** The server's sentence, or ours for a spent or foreign confirmation. */
function failureMessage(err: unknown, withFactor = false): string {
  if (isManagedRefusal(err)) return MANAGED_ACCOUNT_MESSAGE;
  if (getApiErrorCode(err) === "authentication_failed") {
    if (withFactor) {
      return "Your second factor was not accepted, or this confirmation has expired. Nothing was changed. Start again from your profile, and use a new code.";
    }
    return "This confirmation has expired or was already used, or you signed in with another account at the provider. Start again from your profile.";
  }
  return getApiErrorMessage(err, "The change could not be made. Start again from your profile.");
}

/**
 * The step-up started for a link offer. A failure is the offer's own "confirm
 * again or continue" step, so the sign-in already made is never held back.
 */
async function confirmOffer(
  state: string,
  params: URLSearchParams,
  answer: ProviderAnswer,
  listing: MyFederationLinks,
  proofName: string,
): Promise<LinkOfferResult> {
  const hop = readLinkOffer()?.hop;
  const m = messagesFor(resolveLocale(hop?.uiLocale));
  const again = (message: string, canRetry: boolean): LinkOfferResult => ({
    kind: "step_up_required",
    message,
    proofLinks: canRetry ? listing.links : [],
    hop,
  });
  const failed = format(m.linkOfferConfirmFailed, { provider: proofName });

  const code = params.get("code");
  if (params.get("error") === "another_identity") {
    return again(format(m.linkOfferAnotherIdentity, { provider: proofName }), true);
  }
  if (params.get("error") || !code) return again(failed, true);
  try {
    const { step_up_token } = await federationLinksService.completeStepUp(state, code, answer);
    return await finishWithLinkOffer({ step_up_token });
  } catch (err) {
    if (isManagedRefusal(err)) {
      clearLinkOffer();
      return { kind: "managed", hop };
    }
    const said = getApiServerMessage(err);
    // For a 401 the offer's own sentence is in the person's language; the
    // server's, which says why, follows it.
    const message =
      getApiErrorCode(err) === "authentication_failed"
        ? [failed, said].filter(Boolean).join(" ")
        : getApiErrorMessage(err, failed);
    return again(message, getApiErrorReasonCode(err) === "sign_in_too_old");
  }
}

export async function finishStepUp(
  pending: PendingStepUp,
  params: URLSearchParams,
  /** The provider id of the callback path the browser came back to. */
  configId?: string,
): Promise<StepUpOutcome> {
  const { action, proofLinkId, state } = pending;
  const answer = providerAnswer(params, configId);
  // Only ids were stored; the names to show are read again. Best effort.
  const listing: MyFederationLinks = await federationLinksService
    .listMine()
    .catch(() => ({ links: [], providers: [] }));
  const linkName = (id: string) => listing.links.find((l) => l.id === id)?.provider_name;
  const proofName = linkName(proofLinkId) ?? "Your identity provider";

  if (action.kind === "offer") {
    return { kind: "offer", result: await confirmOffer(state, params, answer, listing, proofName) };
  }

  const error = params.get("error");
  if (error) {
    return {
      kind: "failed",
      message: returnErrorMessage(error, proofName),
      canRetry: true,
    };
  }
  const code = params.get("code");
  if (!code) {
    return {
      kind: "failed",
      message: "The provider's response is incomplete. Nothing was changed.",
      canRetry: true,
    };
  }

  let step_up_token: string;
  let expires_in_secs: number;
  try {
    ({ step_up_token, expires_in_secs } = await federationLinksService.completeStepUp(state, code, answer));
  } catch (err) {
    // The server says which of the reasons it was (another account, another
    // session, a spent code): show its sentence.
    return {
      kind: "failed",
      message: isManagedRefusal(err)
        ? MANAGED_ACCOUNT_MESSAGE
        : (getApiServerMessage(err) ?? failureMessage(err)),
      canRetry: getApiErrorReasonCode(err) === "sign_in_too_old",
    };
  }

  if (action.kind === "factors") {
    holdStepUpToken(step_up_token, expires_in_secs);
    return { kind: "factors" };
  }
  return changeLink(action, { step_up_token }, listing);
}

/** Make the change the person confirmed, with the token and, if asked, a factor. */
async function changeLink(
  action: Extract<StepUpAction, { kind: "link" | "unlink" }>,
  proof: AccountProof,
  listing: MyFederationLinks,
): Promise<StepUpOutcome> {
  try {
    if (action.kind === "unlink") {
      const providerName =
        listing.links.find((l) => l.id === action.linkId)?.provider_name ?? "The provider";
      await federationLinksService.unlink(action.linkId, proof);
      return { kind: "unlinked", providerName };
    }
    const invitation = peekInvitation();
    const invited =
      invitation?.federationConfigId === action.federationConfigId ? invitation : null;
    const started = await federationLinksService.start({
      federation_config_id: action.federationConfigId,
      redirect_uri: ssoCallbackUrl(),
      ...proof,
      ...(invited ? { invitation_token: invited.token } : {}),
    });
    if (invited) clearInvitation();
    rememberPendingLink({
      state: started.state,
      providerName:
        listing.providers.find((p) => p.id === action.federationConfigId)?.provider_name ??
        "your identity provider",
    });
    return { kind: "link", authorizeUrl: started.authorize_url };
  } catch (err) {
    // Refused before the token was spent: ask, and send both.
    if (asksForSecondFactor(err)) {
      return {
        kind: "second_factor",
        submit: (factor_proof) => changeLink(action, { ...proof, factor_proof }, listing),
      };
    }
    // The start refused the invitation (or nothing but one would have done):
    // the profile must not offer it again.
    if (action.kind === "link" && (isManagedRefusal(err) || getApiErrorStatus(err) === 400)) {
      clearInvitation();
    }
    return {
      kind: "failed",
      message: failureMessage(err, proof.factor_proof !== undefined),
      // Of the refusals, only a too-old sign-in is worth another try.
      canRetry: getApiErrorReasonCode(err) === "sign_in_too_old",
    };
  }
}
