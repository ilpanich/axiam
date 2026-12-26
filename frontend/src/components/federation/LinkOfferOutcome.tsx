import { useEffect, useRef, useState } from "react";

import { useStepUpConfirm } from "@/components/federation/useStepUpConfirm";
import { Button } from "@/components/ui/button";
import { format, messagesFor, type Locale } from "@/i18n";
import { type LinkOfferResult } from "@/services/linkOffer";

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
}: {
  result: PendingLinkOfferResult;
  locale: Locale;
  username: string;
  onContinue: () => void;
  onSwitch: () => void;
}) {
  const m = messagesFor(locale);
  const [startError, setStartError] = useState<string | null>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  useEffect(() => alertRef.current?.focus(), []);

  const confirmation = useStepUpConfirm({
    links: result.kind === "step_up_required" ? result.proofLinks : [],
    onStart: () => setStartError(null),
    onError: setStartError,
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
    message = format(m.linkOfferOtherAccount, {
      username,
      email: result.email,
      provider: result.providerName,
    });
  } else {
    message = result.message;
  }

  const without =
    result.kind === "step_up_required" || (result.kind === "refused" && result.unavailable);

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
      {startError && (
        <p role="alert" className="text-sm text-destructive">
          {startError}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {result.kind === "step_up_required" && confirmation.buttons({ kind: "offer" })}
        {result.kind === "other_account" ? (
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
