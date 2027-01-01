import api from "@/lib/api";
import {
  getApiErrorCode,
  getApiErrorMessage,
  getApiErrorReasonCode,
  getApiErrorStatus,
} from "@/lib/apiError";
import {
  federationLinksService,
  isManagedRefusal,
  type LinkedProvider,
  type LinkProof,
  type LinkResult,
} from "@/services/federationLinks";
import { asksForSecondFactor } from "@/services/factorProof";
import { revalidateHop, type SsoLoginHop } from "@/services/ssoLogin";

/**
 * Linking an existing account during a provider sign-in (LINK-AT-SIGN-IN).
 *
 * A first provider sign-in whose address already has an account answers with a
 * link offer. The person signs in to that account by the ordinary routes, and
 * only then is the offer redeemed with the new session.
 *
 * The offer token is kept in `sessionStorage` with the login hop, and nowhere
 * else: never in a URL this app builds, a log or an error text. Alone it is
 * worthless, since every use also needs the browser's binding cookie.
 */

/** What the server says about an offer. Nothing is read from the target account. */
export interface LinkOfferInfo {
  provider_name: string;
  provider_kind: string;
  external_account: string;
  external_name?: string;
  email: string;
  /** The provider just used; an older server does not send it. */
  federation_config_id?: string;
  org_slug: string;
  tenant_slug?: string;
  expires_in_secs: number;
}

export interface StoredLinkOffer {
  offer: string;
  hop?: SsoLoginHop;
}

const OFFER_KEY = "axiam.sso.link-offer";
/** The server's tokens are 32 bytes, base64url. */
const TOKEN_RE = /^[A-Za-z0-9_-]{16,512}$/;

/** A token from a URL or a response body, or `null` for anything else. */
export function parseOfferToken(raw: unknown): string | null {
  return typeof raw === "string" && TOKEN_RE.test(raw) ? raw : null;
}

// The provider's name, for the sentence about an offer that has expired. Memory
// only: the stored record holds the offer and the hop.
let providerHint: string | undefined;

export function linkOfferProviderHint(): string | undefined {
  return providerHint;
}

/** `false` when nothing could be stored, so nothing could resume. */
export function rememberLinkOffer(
  offer: string,
  hop: SsoLoginHop | undefined,
  providerName?: string,
): boolean {
  providerHint = providerName;
  try {
    sessionStorage.setItem(OFFER_KEY, JSON.stringify({ offer, ...(hop ? { hop } : {}) }));
    return true;
  } catch {
    return false;
  }
}

/** The stored offer, each field validated again. */
export function readLinkOffer(): StoredLinkOffer | null {
  try {
    const raw = sessionStorage.getItem(OFFER_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { offer?: unknown; hop?: unknown };
    const offer = parseOfferToken(parsed.offer);
    if (!offer) return null;
    const hop = revalidateHop(parsed.hop);
    return { offer, ...(hop ? { hop } : {}) };
  } catch {
    return null;
  }
}

export function clearLinkOffer(): void {
  try {
    sessionStorage.removeItem(OFFER_KEY);
  } catch {
    // Nothing to clear.
  }
}

export const linkOfferService = {
  describe: (offer: string): Promise<LinkOfferInfo> =>
    api
      .post<LinkOfferInfo>("/api/v1/auth/federation/link-offer", { offer })
      .then((r) => r.data),

  /** `keepalive`, so that leaving the page right after does not cancel it. */
  decline: (offer: string): Promise<void> =>
    api
      .post(
        "/api/v1/auth/federation/link-offer/decline",
        { offer },
        { adapter: "fetch", fetchOptions: { keepalive: true } },
      )
      .then(() => undefined),

  complete: (offer: string, proof?: LinkProof): Promise<LinkResult> =>
    api
      .post<LinkResult>("/api/v1/users/me/federation-links/offer/complete", {
        offer,
        ...proof,
      })
      .then((r) => r.data),
};

/** Where redeeming the offer ended; the hop goes with every outcome. */
export type LinkOfferResult = { hop?: SsoLoginHop } & (
  | { kind: "none" }
  | { kind: "linked"; providerName: string }
  | { kind: "not_linked"; providerName?: string }
  /** `email` is missing when the offer could not be described. */
  | { kind: "other_account"; providerName?: string; email?: string }
  | { kind: "step_up_required"; message: string; proofLinks: LinkedProvider[] }
  /** The step-up token is still good, and the second factor is missing (TA-30). */
  | { kind: "factor_required"; providerName?: string; proof: LinkProof }
  /** `error` is the server's sentence about the last password tried. */
  | { kind: "password_required"; providerName?: string; error?: string }
  | { kind: "refused"; message: string; unavailable: boolean; offer: string }
  /** The account is managed by a provider: nothing can be linked by hand. */
  | { kind: "managed" }
  /** The server could not be reached or failed; the offer is kept. */
  | { kind: "retry"; providerName?: string }
  /** The session has ended; the offer is kept for after the next sign-in. */
  | { kind: "sign_in_again"; providerName?: string }
);

/** Whether going on from this result gives the offer up for good. */
export function declines(result: LinkOfferResult): boolean {
  return (
    result.kind === "step_up_required" ||
    result.kind === "password_required" ||
    result.kind === "factor_required" ||
    result.kind === "retry" ||
    (result.kind === "refused" && result.unavailable)
  );
}

/**
 * Redeem the stored offer with the session that now exists. Never throws: a
 * failed link must not hold the person back from the sign-in they completed.
 *
 * The offer stays stored only where it can still be used: another account was
 * signed in to (the person may switch), or a step-up is asked for.
 */
export async function finishWithLinkOffer(proof?: LinkProof): Promise<LinkOfferResult> {
  const stored = readLinkOffer();
  if (!stored) return { kind: "none" };
  const { offer, hop } = stored;
  const done = (result: LinkOfferResult): LinkOfferResult => {
    clearLinkOffer();
    return result;
  };

  // Read first, for the names the outcome speaks of.
  let info: LinkOfferInfo | undefined;
  try {
    info = await linkOfferService.describe(offer);
  } catch (err) {
    if (getApiErrorStatus(err) === 401) {
      return done({ kind: "not_linked", providerName: providerHint, hop });
    }
  }
  const providerName = info?.provider_name ?? providerHint;

  // A request with a password is not repeated after a refresh, so an aged-out
  // session is renewed by an ordinary read first.
  if (proof && "current_password" in proof) {
    try {
      await federationLinksService.listMine();
    } catch (err) {
      if (getApiErrorStatus(err) === 401) return { kind: "sign_in_again", providerName, hop };
    }
  }

  try {
    const result = await linkOfferService.complete(offer, proof);
    return done({ kind: "linked", providerName: result.link.provider_name, hop });
  } catch (err) {
    const status = getApiErrorStatus(err);
    const message = getApiErrorMessage(err);
    // The offer itself is gone, whatever was sent with it.
    if (status === 401 && getApiErrorReasonCode(err) === "link_offer_invalid") {
      return done({ kind: "not_linked", providerName, hop });
    }
    const passwordSent = proof !== undefined && "current_password" in proof;
    // Neither a retry nor a proof would change this answer.
    if (isManagedRefusal(err)) return done({ kind: "managed", hop });
    // No answer, a failure of the server or a rate limit: nothing was decided.
    // A rate-limited password is asked for again instead (below).
    if (status === undefined || status >= 500 || (status === 429 && !passwordSent)) {
      return { kind: "retry", providerName, hop };
    }
    // With a password sent and the offer just described, these are about the
    // password: ask again.
    if (passwordSent && (status === 400 || status === 401 || status === 429)) {
      return { kind: "password_required", providerName, error: message, hop };
    }
    // A wrong, spent or unfitting step-up token: the offer is still good.
    if (proof && "step_up_token" in proof && (status === 400 || status === 401)) {
      return { kind: "retry", providerName, hop };
    }
    // The refresh did not help either.
    if (status === 401) return { kind: "sign_in_again", providerName, hop };
    if (status === 409 && getApiErrorReasonCode(err) === "signed_in_to_another_account") {
      return { kind: "other_account", providerName, ...(info && { email: info.email }), hop };
    }
    if (status === 403 && getApiErrorCode(err) === "step_up_required") {
      if (getApiErrorReasonCode(err) === "current_password") {
        return { kind: "password_required", providerName, hop };
      }
      // Nothing was spent. A password is typed again, beside the factor.
      if (asksForSecondFactor(err) && proof) {
        return passwordSent
          ? { kind: "password_required", providerName, error: message, hop }
          : { kind: "factor_required", providerName, proof, hop };
      }
      const listing = await federationLinksService.listMine().catch(() => ({ links: [] }));
      return { kind: "step_up_required", message, proofLinks: listing.links, hop };
    }
    if (status === 403 && getApiErrorCode(err) === "step_up_unavailable") {
      return done({ kind: "refused", message, unavailable: true, offer, hop });
    }
    if (status === 409) {
      return done({ kind: "refused", message, unavailable: false, offer, hop });
    }
    return done({ kind: "not_linked", providerName, hop });
  }
}
