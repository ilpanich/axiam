import { useRef, useState, useLayoutEffect } from "react";

import { useSecondFactor } from "@/components/auth/useSecondFactor";
import { useStepUpConfirm } from "@/components/federation/useStepUpConfirm";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { format, messagesFor, type Locale, type MessageKey } from "@/i18n";
import { isManagedRefusal, type LinkProof } from "@/services/federationLinks";
import { declines, type LinkOfferResult } from "@/services/linkOffer";
import type { WebauthnFailure } from "@/services/webauthn";

const CEREMONY_MESSAGE: Record<WebauthnFailure, MessageKey> = {
  cancelled: "webauthnCancelled",
  // A registration's failure only; an assertion does not end in it.
  "already-registered": "webauthnCancelled",
  timeout: "webauthnTimeout",
  unsupported: "webauthnUnsupported",
  unknown: "webauthnCancelled",
};

/** The results a person has to act on after a completed sign-in. */
export type PendingLinkOfferResult = Exclude<LinkOfferResult, { kind: "none" | "linked" }>;

/**
 * What is shown instead of going straight on when the offer did not end in a
 * link (LINK-AT-SIGN-IN). Every branch has a way to continue with the sign-in.
 */
export function LinkOfferOutcome({
  result,
  locale,
  username,
  onContinue,
  onSwitch,
  onProof,
  onRetry,
  onManaged,
}: {
  result: PendingLinkOfferResult;
  locale: Locale;
  username: string;
  onContinue: () => void;
  onSwitch: () => void;
  onProof: (proof: LinkProof) => Promise<void>;
  onRetry: () => Promise<void>;
  /** The confirmation was refused because a provider manages the account. */
  onManaged: () => void;
}) {
  const m = messagesFor(locale);
  const [startError, setStartError] = useState<string | null>(null);
  // Component state only, and cleared as soon as it is sent.
  const [password, setPassword] = useState("");
  const [sending, setSending] = useState(false);
  const [factorError, setFactorError] = useState<string | null>(null);
  const factor = useSecondFactor({
    id: "link_offer_second_factor",
    texts: {
      codeLabel: m.secondFactorCodeLabel,
      codeHelp: m.secondFactorCodeHelp,
      orKey: m.secondFactorOrKey,
      keyOnly: m.secondFactorKeyOnly,
      missing: m.totpLengthRequired,
      keyUnsupported: m.webauthnUnsupported,
      ceremony: (failure) => m[CEREMONY_MESSAGE[failure]],
    },
  });
  const sendProof = async (proof: LinkProof) => {
    setFactorError(null);
    setSending(true);
    try {
      const factor_proof = await factor.collect();
      await onProof(factor_proof ? { ...proof, factor_proof } : proof);
    } catch (err) {
      // Only the factor can fail here: `onProof` never throws.
      setFactorError(factor.failure(err) ?? m.linkOfferFactorFailed);
    } finally {
      setSending(false);
    }
  };
  const alertRef = useRef<HTMLDivElement>(null);
  const passwordErrorRef = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => (passwordErrorRef.current ?? alertRef.current)?.focus(), [result]);

  const confirmation = useStepUpConfirm({
    links: result.kind === "step_up_required" ? result.proofLinks : [],
    onStart: () => setStartError(null),
    onError: (error, err) => {
      if (isManagedRefusal(err)) onManaged();
      else setStartError(error);
    },
    texts: {
      confirmWith: (provider) => format(m.linkOfferConfirmWith, { provider }),
      startFailed: (provider) => format(m.linkOfferConfirmStartFailed, { provider }),
      storageBlocked: m.linkOfferStorageBlocked,
    },
  });

  let message: string;
  if (result.kind === "not_linked") {
    message = format(m.linkOfferNotLinked, {
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "other_account") {
    const { email } = result;
    message = format(email ? m.linkOfferOtherAccount : m.linkOfferOtherAccountUnnamed, {
      username,
      email: email ?? "",
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "password_required") {
    message = format(m.linkOfferPasswordPrompt, {
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "factor_required") {
    message = format(m.linkOfferFactorPrompt, {
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "sign_in_again") {
    message = format(m.linkOfferSessionEnded, {
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "retry") {
    message = format(m.linkOfferUnreachable, {
      provider: result.providerName ?? m.linkOfferYourProvider,
    });
  } else if (result.kind === "managed") {
    message = m.linkOfferManaged;
  } else {
    message = result.message;
  }

  const without = declines(result);

  return (
    <div className="space-y-4">
      <div
        ref={alertRef}
        tabIndex={-1}
        role="alert"
        className="rounded-md border border-primary/30 bg-primary/10 p-3 text-sm text-foreground"
      >
        {message}
      </div>
      {result.kind === "password_required" && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            const sent = password;
            if (!sent) return;
            setPassword("");
            void sendProof({ current_password: sent });
          }}
        >
          {result.error && !sending && (
            <p
              ref={passwordErrorRef}
              tabIndex={-1}
              role="alert"
              className="text-sm text-destructive"
            >
              {result.error}
            </p>
          )}
          <Label htmlFor="link_offer_password">{m.passwordLabel}</Label>
          <Input
            id="link_offer_password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          {factor.field}
          <Button type="submit" size="sm" disabled={sending || !password}>
            {format(m.linkOfferPasswordSubmit, {
              provider: result.providerName ?? m.linkOfferYourProvider,
            })}
          </Button>
        </form>
      )}
      {result.kind === "factor_required" && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void sendProof(result.proof);
          }}
        >
          {factor.field}
          <Button type="submit" size="sm" disabled={sending}>
            {format(m.linkOfferPasswordSubmit, {
              provider: result.providerName ?? m.linkOfferYourProvider,
            })}
          </Button>
        </form>
      )}
      {factorError && (
        <p role="alert" className="text-sm text-destructive">
          {factorError}
        </p>
      )}
      {startError && (
        <p role="alert" className="text-sm text-destructive">
          {startError}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {result.kind === "step_up_required" && confirmation.buttons({ kind: "offer" })}
        {result.kind === "retry" && (
          <Button
            type="button"
            size="sm"
            disabled={sending}
            onClick={() => {
              setSending(true);
              void onRetry().finally(() => setSending(false));
            }}
          >
            {m.linkOfferRetry}
          </Button>
        )}
        {result.kind === "sign_in_again" ? (
          <Button type="button" size="sm" onClick={onSwitch}>
            {m.linkOfferSignInAgain}
          </Button>
        ) : result.kind === "other_account" ? (
          <>
            <Button type="button" size="sm" onClick={onContinue}>
              {format(m.linkOfferContinueAs, { username })}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={onSwitch}>
              {m.linkOfferSwitch}
            </Button>
          </>
        ) : (
          <Button
            type="button"
            size="sm"
            variant={without ? "outline" : "default"}
            onClick={onContinue}
          >
            {without ? m.linkOfferContinueWithout : m.linkOfferContinue}
          </Button>
        )}
      </div>
    </div>
  );
}
