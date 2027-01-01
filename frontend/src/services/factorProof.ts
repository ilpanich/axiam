import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";

import { getApiErrorCode, getApiErrorReasonCode, getApiErrorStatus } from "@/lib/apiError";

/**
 * Proof of a second factor the account already has (TA-30). The server asks for
 * it, beside the password or the step-up token, when a factor is added, replaced
 * or removed and when a provider is linked or unlinked. Each proof works once.
 */
export type FactorProof =
  | { totp_code: string }
  | { state_token: string; response: AuthenticationResponseJSON };

/** What confirms a change of how the account is signed into. */
export type AccountProof = (
  | { current_password: string }
  | { step_up_token: string }
) & { factor_proof?: FactorProof };

/** The server wants a second factor as well. Nothing was checked or spent. */
export function asksForSecondFactor(err: unknown): boolean {
  return (
    getApiErrorStatus(err) === 403 &&
    getApiErrorCode(err) === "step_up_required" &&
    getApiErrorReasonCode(err) === "second_factor"
  );
}

// A step-up token fetched for a change of the account's factors, on its way from
// the callback page to the page that makes the change. In memory only.
let held: { token: string; until: number } | null = null;

export function holdStepUpToken(token: string, expiresInSecs: number): void {
  held = { token, until: Date.now() + expiresInSecs * 1000 };
}

export function heldStepUpToken(): string | null {
  return held && held.until > Date.now() ? held.token : null;
}

export function dropStepUpToken(): void {
  held = null;
}
