import { useRef, useState } from "react";
import { useNavigate, type NavigateOptions } from "react-router";

import {
  LinkOfferOutcome,
  type PendingLinkOfferResult,
} from "@/components/federation/LinkOfferOutcome";
import { PublicLayout } from "@/components/layout/PublicLayout";
import { resolveLocale, type Locale } from "@/i18n";
import api from "@/lib/api";
import { queryClient } from "@/lib/queryClient";
import { resumeLoginHop } from "@/lib/returnTo";
import {
  clearLinkOffer,
  declines,
  finishWithLinkOffer,
  linkOfferService,
  readLinkOffer,
  type LinkOfferResult,
} from "@/services/linkOffer";
import { loginHopRetryPath } from "@/services/ssoLogin";
import { useAuthStore } from "@/stores/auth";

/**
 * The end of a sign-in, for the three pages that can be it: redeem a stored link
 * offer, then resume the login hop (or go to the dashboard). Call `finish` only
 * once a full session exists. Without a stored offer it is exactly
 * `resumeLoginHop`.
 *
 * While `view` is not `null` the person has something to decide, and the page
 * renders it instead of its own content.
 */
export function useLinkOfferEnd({
  locale,
  navigateOptions,
}: { locale?: Locale; navigateOptions?: NavigateOptions } = {}) {
  const navigate = useNavigate();
  const [pending, setPending] = useState<{
    result: PendingLinkOfferResult;
    target: string | null;
  } | null>(null);
  const finishing = useRef(false);

  const go = (target: string | null, state?: unknown) =>
    resumeLoginHop(target, (path) => {
      const options = state ? { ...navigateOptions, state } : navigateOptions;
      if (options) navigate(path, options);
      else navigate(path);
    });

  const localeOf = (result: LinkOfferResult) => locale ?? resolveLocale(result.hop?.uiLocale);

  const settle = (result: LinkOfferResult, returnTo: string | null) => {
    const target = returnTo ?? result.hop?.returnTo ?? null;
    if (result.kind === "none") go(target);
    else if (result.kind === "linked") {
      go(target, { linkedNotice: { provider: result.providerName, locale: localeOf(result) } });
    } else setPending({ result, target });
  };

  const finish = async (returnTo: string | null) => {
    // Once: a second sign-in signal must neither repeat nor overtake the first.
    if (finishing.current) return;
    if (!readLinkOffer()) {
      go(returnTo);
      return;
    }
    finishing.current = true;
    settle(await finishWithLinkOffer(), returnTo);
  };

  const goOn = ({ result, target }: NonNullable<typeof pending>) => {
    const offer = result.kind === "refused" ? result.offer : readLinkOffer()?.offer;
    // Best effort and not awaited: the person is not kept waiting for it.
    if (offer && declines(result)) {
      void linkOfferService.decline(offer).catch(() => undefined);
    }
    clearLinkOffer();
    go(target);
  };

  /** Sign out and go back to the sign-in page, keeping the offer. */
  const switchAccount = async () => {
    try {
      await api.post("/api/v1/auth/logout");
    } catch {
      // The local state is cleared either way.
    }
    queryClient.clear();
    useAuthStore.getState().clearAuth();
    const hop =
      pending?.result.hop ?? (pending?.target ? { returnTo: pending.target } : undefined);
    // A full load: the sign-in page may be the one already mounted.
    window.location.assign(loginHopRetryPath(hop));
  };

  const view = pending ? (
    <PublicLayout>
      <LinkOfferOutcome
        result={pending.result}
        locale={localeOf(pending.result)}
        username={useAuthStore.getState().user?.username ?? ""}
        onContinue={() => goOn(pending)}
        onManaged={() => {
          clearLinkOffer();
          settle({ kind: "managed", hop: pending.result.hop }, pending.target);
        }}
        onSwitch={() => void switchAccount()}
        onRetry={async () => settle(await finishWithLinkOffer(), pending.target)}
        onPassword={async (password) =>
          settle(await finishWithLinkOffer({ current_password: password }), pending.target)
        }
      />
    </PublicLayout>
  ) : null;

  return { finish, settle, view };
}
