import { useEffect, useRef, useState, useLayoutEffect } from "react";
import { useLocation } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, Link2, Loader2, Unlink } from "lucide-react";

import { useSecondFactor } from "@/components/auth/useSecondFactor";
import { unavailableText } from "@/components/federation/unavailableText";
import { useStepUpConfirm } from "@/components/federation/useStepUpConfirm";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getApiErrorCode, getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { invalidateEntity } from "@/lib/queryInvalidation";
import {
  clearInvitation,
  clearPendingStepUp,
  federationLinksService,
  isManagedRefusal,
  MANAGED_ACCOUNT_MESSAGE,
  parseStepUpAction,
  peekInvitation,
  rememberPendingLink,
  type LinkableProvider,
  type LinkedProvider,
} from "@/services/federationLinks";
import { asksForSecondFactor } from "@/services/factorProof";
import { ssoCallbackUrl } from "@/services/ssoLogin";
import { useResendVerification } from "./useResendVerification";

/** What `SsoCallbackPage` hands back after completing a link. */
export interface LinkOutcomeState {
  linkedProvider?: string;
  /** The provider account that was linked (its email, or a masked subject). */
  linkedAccount?: string;
  alreadyLinked?: boolean;
  /** A link removed after a step-up (H-134). */
  unlinkedProvider?: string;
  /** A failed step-up the person chose to try again. */
  retryStepUp?: unknown;
}

/**
 * Profile → "Linked sign-in providers" (U-2b).
 *
 * Lists the providers linked to the signed-in account, starts a browser link
 * and removes a link. Either change is confirmed first, as the server says
 * (`step_up`, H-134): with the current password, or by signing in again at a
 * provider that is already linked. Where neither is possible the section says
 * how to get a password. The server refuses to remove the last way in.
 *
 * An administrator's invitation, carried here from the mail by `/link-provider`,
 * preselects its provider and is sent with the start request, which spends it.
 *
 * An account managed by a provider (LINK-MANAGED) changes nothing here, except
 * that an invitation still links the invited provider, and only that one.
 */
export function LinkedProvidersSection() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const outcome = (location.state ?? null) as LinkOutcomeState | null;

  const [invitation, setInvitation] = useState(peekInvitation);
  const [retryAction] = useState(() => parseStepUpAction(outcome?.retryStepUp));
  const [linkingId, setLinkingId] = useState<string | null>(
    retryAction?.kind === "link" ? retryAction.federationConfigId : null,
  );
  const [password, setPassword] = useState("");
  const [startError, setStartError] = useState<string | null>(null);
  const [unlinkId, setUnlinkId] = useState<string | null>(
    retryAction?.kind === "unlink" ? retryAction.linkId : null,
  );
  const [unlinkPassword, setUnlinkPassword] = useState("");
  const [unlinkError, setUnlinkError] = useState<string | null>(null);
  const [stepUpError, setStepUpError] = useState<string | null>(null);
  // TA-30: an account with a second factor proves it as well. One form is open
  // at a time as far as the field is concerned: each has its own.
  const linkFactor = useSecondFactor({ id: "link_second_factor" });
  const unlinkFactor = useSecondFactor({ id: "unlink_second_factor" });
  const verification = useResendVerification();
  // A change was refused as managed, whatever the listing said before.
  const [refusedAsManaged, setRefusedAsManaged] = useState(false);

  // Being here means no step-up is under way: drop one that was abandoned.
  useEffect(() => clearPendingStepUp(), []);
  // Coming back from a provider, focus lands on what happened.
  const outcomeRef = useRef<HTMLParagraphElement>(null);
  useLayoutEffect(() => outcomeRef.current?.focus(), []);

  const { data, isLoading, error } = useQuery({
    queryKey: ["my-federation-links"],
    queryFn: federationLinksService.listMine,
  });

  const links = data?.links ?? [];
  // A provider manages this account: nothing here can change its links.
  const managed = refusedAsManaged || data?.managed === true;
  // A server without the step-up sends nothing, which is the password form.
  const stepUp = data?.step_up ?? "password";
  const linkedConfigIds = new Set(links.map((l) => l.federation_config_id));
  const linkable = (data?.providers ?? []).filter(
    (p) =>
      p.linkable_in_browser &&
      !linkedConfigIds.has(p.id) &&
      (!managed || p.id === invitation?.federationConfigId),
  );
  const invitedProvider =
    invitation && stepUp !== "unavailable"
      ? linkable.find((p) => p.id === invitation.federationConfigId)
      : undefined;
  const linking = linkable.find((p) => p.id === linkingId) ?? null;
  // A managed account hears why it cannot confirm only when it was invited.
  const cannotConfirm = stepUp === "unavailable" && (!managed || linkable.length > 0);

  /** The invitation is of no further use, here or after a reload. */
  const dropInvitation = () => {
    clearInvitation();
    setInvitation(null);
  };

  /** A refusal that means the listing is out of date. */
  const refreshOnRefusal = (err: unknown) => {
    if (isManagedRefusal(err)) setRefusedAsManaged(true);
    if (isManagedRefusal(err) || getApiErrorCode(err)?.startsWith("step_up_")) {
      invalidateEntity(queryClient, "my-federation-links");
      // A factor added elsewhere is why the field was not there.
      if (asksForSecondFactor(err)) invalidateEntity(queryClient, "mfaMethods");
    }
  };

  const confirmation = useStepUpConfirm({
    links,
    onStart: () => setStepUpError(null),
    onError: (message, err) => {
      // The step-up is open to a managed account while an invitation is.
      if (isManagedRefusal(err)) dropInvitation();
      refreshOnRefusal(err);
      setStepUpError(message);
    },
  });
  const confirmButtons = confirmation.buttons;

  const startMutation = useMutation({
    mutationFn: async (provider: LinkableProvider) => {
      const factor_proof = await linkFactor.collect();
      const useInvitation =
        invitation && invitation.federationConfigId === provider.id
          ? invitation.token
          : undefined;
      return federationLinksService.start({
        federation_config_id: provider.id,
        redirect_uri: ssoCallbackUrl(),
        current_password: password,
        ...(factor_proof ? { factor_proof } : {}),
        ...(useInvitation ? { invitation_token: useInvitation } : {}),
      });
    },
    onSuccess: (started, provider) => {
      // The invitation was spent by the start request; it cannot be reused.
      if (invitation?.federationConfigId === provider.id) clearInvitation();
      rememberPendingLink({ state: started.state, providerName: provider.provider_name });
      window.location.assign(started.authorize_url);
    },
    onError: (err: unknown, provider) => {
      const notProven = linkFactor.failure(err);
      if (notProven) {
        setStartError(notProven);
        return;
      }
      refreshOnRefusal(err);
      const status = getApiErrorStatus(err);
      const refusedOutright = isManagedRefusal(err);
      if (
        (status === 400 || refusedOutright) &&
        invitation?.federationConfigId === provider.id
      ) {
        // Expired, used, or not for this account: drop it so the next attempt
        // is an ordinary self-service link.
        dropInvitation();
      }
      // The managed notice says it.
      if (refusedOutright) return;
      setStartError(
        status === 401
          ? notAccepted(linkFactor.needed)
          : getApiErrorMessage(err, `Could not start linking ${provider.provider_name}.`),
      );
    },
  });

  const unlinkMutation = useMutation({
    mutationFn: async (link: LinkedProvider) => {
      const factor_proof = await unlinkFactor.collect();
      return federationLinksService.unlink(link.id, {
        current_password: unlinkPassword,
        ...(factor_proof ? { factor_proof } : {}),
      });
    },
    onSuccess: () => {
      setUnlinkId(null);
      setUnlinkPassword("");
      setUnlinkError(null);
      invalidateEntity(queryClient, "my-federation-links");
    },
    onError: (err: unknown) => {
      const notProven = unlinkFactor.failure(err);
      if (notProven) {
        setUnlinkError(notProven);
        return;
      }
      refreshOnRefusal(err);
      const status = getApiErrorStatus(err);
      setUnlinkError(
        // For the last way in (409) the server says what to do, which depends
        // on the account: an account without a password cannot just set one.
        status === 409
          ? getApiErrorMessage(err, "This is your only way to sign in.")
          : status === 401
            ? notAccepted(unlinkFactor.needed)
            : getApiErrorMessage(err, "Could not remove this link."),
      );
    },
  });

  const beginLink = (provider: LinkableProvider) => {
    setLinkingId(provider.id);
    linkFactor.clear();
    setUnlinkId(null);
    setPassword("");
    setStartError(null);
    setStepUpError(null);
  };

  const beginUnlink = (link: LinkedProvider) => {
    setUnlinkId(link.id);
    unlinkFactor.clear();
    if (stepUp === "provider") setLinkingId(null);
    setUnlinkPassword("");
    setUnlinkError(null);
    setStepUpError(null);
  };

  const cancelUnlink = () => {
    setUnlinkId(null);
    setUnlinkPassword("");
    setUnlinkError(null);
    setStepUpError(null);
  };

  return (
    <section className="glass-card p-6" aria-label="Linked sign-in providers">
      <div className="flex items-center gap-3 mb-5">
        <Link2 size={18} className="text-primary" aria-hidden="true" />
        <h2 className="text-base font-semibold text-foreground">Linked sign-in providers</h2>
      </div>

      {(outcome?.linkedProvider || outcome?.unlinkedProvider) && (
        <p
          ref={outcomeRef}
          tabIndex={-1}
          role="status"
          className="mb-4 flex items-center gap-2 text-sm text-emerald-400"
        >
          <CheckCircle2 size={14} aria-hidden="true" />
          {outcome.linkedProvider
            ? linkOutcomeMessage(
                outcome.linkedProvider,
                outcome.linkedAccount,
                outcome.alreadyLinked,
              )
            : `${outcome.unlinkedProvider} was unlinked from your account.`}
        </p>
      )}

      {managed && (
        <p
          role="status"
          className="mb-4 rounded-md border border-primary/30 bg-primary/10 p-3 text-sm text-foreground"
        >
          {MANAGED_ACCOUNT_MESSAGE}
        </p>
      )}

      {cannotConfirm && !error && (
        <div className="mb-4 rounded-md border border-amber-400/30 bg-amber-400/10 p-3 text-sm">
          <p role="status" className="text-foreground">
            {unavailableText(data?.first_password)}
          </p>
          {data?.first_password === "verify_email_first" && (
            <Button
              size="sm"
              variant="outline"
              className="mt-2"
              disabled={verification.isPending}
              onClick={verification.resend}
            >
              {verification.isPending ? "Sending..." : "Resend verification email"}
            </Button>
          )}
          {verification.message && (
            <p role="status" className="mt-2 text-muted-foreground">
              {verification.message}
            </p>
          )}
        </div>
      )}

      {invitedProvider && !linking && (
        <div className="mb-4 rounded-md border border-primary/30 bg-primary/10 p-3 text-sm">
          <p className="text-foreground">
            Your administrator invited you to link {invitedProvider.provider_name} to this account.
          </p>
          <Button size="sm" className="mt-2" onClick={() => beginLink(invitedProvider)}>
            Link {invitedProvider.provider_name}
          </Button>
        </div>
      )}

      {isLoading && (
        <div className="flex justify-center py-4">
          <Loader2 size={20} className="animate-spin text-primary/60" aria-label="Loading" />
        </div>
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          Could not load your linked providers.
        </p>
      )}

      {!isLoading && !error && (
        <div className="space-y-4">
          {links.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No sign-in provider is linked to your account.
            </p>
          ) : (
            <ul className="divide-y divide-white/5">
              {links.map((link) => (
                <li key={link.id} className="flex items-center justify-between gap-4 py-2">
                  <div>
                    <p className="text-sm font-medium text-foreground">{link.provider_name}</p>
                    <p className="text-xs text-muted-foreground">
                      {link.external_account || link.external_email || "No email shared"} · linked{" "}
                      {new Date(link.created_at).toLocaleDateString()}
                    </p>
                  </div>
                  {managed || stepUp === "unavailable" ? null : unlinkId !== link.id ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Unlink ${link.provider_name}`}
                      onClick={() => beginUnlink(link)}
                    >
                      <Unlink size={14} aria-hidden="true" />
                      Unlink
                    </Button>
                  ) : stepUp === "provider" ? (
                    <div
                      role="group"
                      aria-label={`Confirm unlinking ${link.provider_name}`}
                      className="flex flex-wrap items-center justify-end gap-2"
                    >
                      <p className="w-full text-right text-xs text-muted-foreground">
                        Sign in again to confirm removing {link.provider_name}.
                      </p>
                      {confirmButtons({ kind: "unlink", linkId: link.id })}
                      <Button type="button" size="sm" variant="outline" onClick={cancelUnlink}>
                        Cancel
                      </Button>
                      {stepUpError && (
                        <p role="alert" className="w-full text-right text-sm text-destructive">
                          {stepUpError}
                        </p>
                      )}
                    </div>
                  ) : (
                    <form
                      className="flex flex-wrap items-end gap-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        if (unlinkPassword) unlinkMutation.mutate(link);
                      }}
                    >
                      <div className="space-y-1">
                        <Label htmlFor="unlink_current_password" className="text-xs">
                          Current password to unlink
                        </Label>
                        <Input
                          id="unlink_current_password"
                          type="password"
                          autoComplete="current-password"
                          value={unlinkPassword}
                          onChange={(e) => setUnlinkPassword(e.target.value)}
                          autoFocus
                        />
                      </div>
                      {unlinkFactor.field}
                      <Button
                        type="submit"
                        size="sm"
                        variant="destructive"
                        disabled={unlinkMutation.isPending || unlinkPassword.length === 0}
                      >
                        Remove
                      </Button>
                      <Button type="button" size="sm" variant="outline" onClick={cancelUnlink}>
                        Cancel
                      </Button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}

          {/* The form that would show it went with the invitation. */}
          {managed && !linking && startError && (
            <p role="alert" className="text-sm text-destructive">
              {startError}
            </p>
          )}

          {unlinkError && !managed && (
            <p role="alert" className="flex items-start gap-2 text-sm text-destructive">
              <AlertCircle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              {unlinkError}
            </p>
          )}

          {stepUp === "unavailable" ? null : linking && stepUp === "provider" ? (
            <div
              role="group"
              aria-label={`Confirm linking ${linking.provider_name}`}
              className="space-y-3 rounded-md border border-white/10 p-4"
            >
              <p className="text-sm text-foreground">
                Linking {linking.provider_name} lets it sign you in to this account. Confirm by
                signing in again at a provider that is already linked; you will then be sent to{" "}
                {linking.provider_name}.
              </p>
              {stepUpError && (
                <p role="alert" className="text-sm text-destructive">
                  {stepUpError}
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                {confirmButtons({ kind: "link", federationConfigId: linking.id })}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setLinkingId(null)}
                  disabled={confirmation.isPending}
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : linking ? (
            <form
              className="space-y-3 rounded-md border border-white/10 p-4"
              onSubmit={(e) => {
                e.preventDefault();
                setStartError(null);
                startMutation.mutate(linking);
              }}
            >
              <p className="text-sm text-foreground">
                Linking {linking.provider_name} lets it sign you in to this account. Confirm
                with your current password; you will then be sent to {linking.provider_name}.
              </p>
              <div className="space-y-2">
                <Label htmlFor="link_current_password">Current password</Label>
                <Input
                  id="link_current_password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoFocus
                />
              </div>
              {linkFactor.field}
              {startError && (
                <p role="alert" className="text-sm text-destructive">
                  {startError}
                </p>
              )}
              <div className="flex gap-2">
                <Button type="submit" size="sm" disabled={startMutation.isPending}>
                  {startMutation.isPending ? "Starting…" : `Continue to ${linking.provider_name}`}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setLinkingId(null)}
                  disabled={startMutation.isPending}
                >
                  Cancel
                </Button>
              </div>
            </form>
          ) : (
            // A managed account has the invitation's own button, and no other.
            !managed &&
            linkable.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {linkable.map((p) => (
                  <Button key={p.id} size="sm" variant="outline" onClick={() => beginLink(p)}>
                    Link {p.provider_name}
                  </Button>
                ))}
              </div>
            )
          )}
        </div>
      )}
    </section>
  );
}

/** A `401` does not say which of the proofs was wrong. */
function notAccepted(withFactor: boolean): string {
  return withFactor
    ? "Your current password or your second factor was not accepted. A code from your authenticator app works only once."
    : "Your current password was not accepted.";
}

/**
 * The success line after a link (U-bundle review M2): it names the provider
 * account that was linked, so the person can see it is theirs.
 */
function linkOutcomeMessage(
  provider: string,
  account: string | undefined,
  alreadyLinked: boolean | undefined,
): string {
  const who = account ? `${provider} account ${account}` : provider;
  return alreadyLinked
    ? `${who} was already linked to your account.`
    : `${who} is now linked to your account.`;
}
