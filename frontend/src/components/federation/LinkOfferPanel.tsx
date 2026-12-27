import { useLayoutEffect, useRef } from "react";

import { Button } from "@/components/ui/button";
import { format, type Bundle } from "@/i18n";
import { type LinkOfferInfo } from "@/services/linkOffer";

/**
 * Who is about to be linked, shown above the sign-in form before any credential
 * is entered. It says nothing about the account beyond that it exists: what helps
 * every kind of account is said to everyone.
 *
 * `compact` is the second-factor step, where only the first lines stay.
 */
export function LinkOfferPanel({
  info,
  m,
  compact,
  onDecline,
}: {
  info: LinkOfferInfo;
  m: Bundle;
  compact: boolean;
  onDecline: () => void;
}) {
  const provider = info.provider_name;
  const headingRef = useRef<HTMLHeadingElement>(null);
  // A layout effect: the focus is there with the commit that shows the panel,
  // not some time after it.
  useLayoutEffect(() => headingRef.current?.focus(), []);

  return (
    <div
      role="region"
      aria-labelledby="link-offer-heading"
      className="mb-4 space-y-2 rounded-md border border-primary/30 bg-primary/10 p-3 text-sm text-foreground"
    >
      <h2
        id="link-offer-heading"
        ref={headingRef}
        tabIndex={-1}
        className="text-base font-semibold"
      >
        {m.linkOfferHeading}
      </h2>
      <p className="break-words">{format(m.linkOfferIntro, { email: info.email, provider })}</p>
      {!compact && (
        <>
          <p className="break-words">
            {format(m.linkOfferAccount, { provider })}{" "}
            <strong>{info.external_name ?? info.external_account}</strong> (
            {info.external_name
              ? format(m.linkOfferReported, { account: info.external_account, provider })
              : format(m.linkOfferReportedBy, { provider })}
            )
          </p>
          <p className="text-muted-foreground">{format(m.linkOfferNotYours, { provider })}</p>
          <p>{m.linkOfferAnyWay}</p>
          <p className="text-muted-foreground">{m.linkOfferNeverCreated}</p>
          <Button type="button" variant="outline" size="sm" onClick={onDecline}>
            {format(m.linkOfferDecline, { provider })}
          </Button>
        </>
      )}
    </div>
  );
}
