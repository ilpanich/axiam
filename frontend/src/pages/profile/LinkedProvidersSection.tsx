import { useEffect, useRef, useState } from "react";
import { useLocation } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, Link2, Loader2, Unlink } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getApiErrorCode, getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { invalidateEntity } from "@/lib/queryInvalidation";
import {
  clearInvitation,
  clearPendingStepUp,
  federationLinksService,
  parseStepUpAction,
  peekInvitation,
  rememberPendingLink,
  rememberPendingStepUp,
  type FirstPassword,
  type LinkableProvider,
  type LinkedProvider,
  type StepUpAction,
} from "@/services/federationLinks";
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
 */
export function LinkedProvidersSection() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const outcome = (location.state ?? null) as LinkOutcomeState | null;

  const [invitation] = useState(peekInvitation);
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
  const verification = useResendVerification();

  // Being here means no step-up is under way: drop one that was abandoned.
  useEffect(() => clearPendingStepUp(), []);
  // Coming back from a provider, focus lands on what happened.
  const outcomeRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => outcomeRef.current?.focus(), []);

  const { data, isLoading, error } = useQuery({
    queryKey: ["my-federation-links"],
    queryFn: federationLinksService.listMine,
  });

  const links = data?.links ?? [];
  // A server without the step-up sends nothing, which is the password form.
  const stepUp = data?.step_up ?? "password";
  const proofLinks = links.filter((l) => l.can_step_up);
  const linkedConfigIds = new Set(links.map((l) => l.federation_config_id));
  const linkable = (data?.providers ?? []).filter(
    (p) => p.linkable_in_browser && !linkedConfigIds.has(p.id),
  );
  const invitedProvider =
    invitation && stepUp !== "unavailable"
      ? linkable.find((p) => p.id === invitation.federationConfigId)
      : undefined;
  const linking = linkable.find((p) => p.id === linkingId) ?? null;

  /** A refusal that means the listing no longer says how to confirm. */
  const refreshOnStepUpRefusal = (err: unknown) => {
    if (getApiErrorCode(err)?.startsWith("step_up_")) {
      invalidateEntity(queryClient, "my-federation-links");
    }
  };

  const stepUpMutation = useMutation({
    mutationFn: async (vars: { proof: LinkedProvider; action: StepUpAction }) => {
      const started = await federationLinksService.startStepUp({
        link_id: vars.proof.id,
        redirect_uri: ssoCallbackUrl(),
      });
      const stored = rememberPendingStepUp({
        state: started.state,
        proofLinkId: vars.proof.id,
        action: vars.action,
      });
      // Without the record nothing could resume, so do not leave.
      return stored ? started.authorize_url : null;
    },
    onSuccess: (authorizeUrl) => {
      if (authorizeUrl) {
        window.location.assign(authorizeUrl);
      } else {
        setStepUpError(
          "Your browser is blocking this site's storage, which is needed to finish after you sign in again.",
        );
      }
    },
    onError: (err: unknown, vars) => {
      refreshOnStepUpRefusal(err);
      setStepUpError(
        getApiErrorMessage(err, `Could not start confirming with ${vars.proof.provider_name}.`),
      );
    },
  });

  const startMutation = useMutation({
    mutationFn: (provider: LinkableProvider) => {
      const useInvitation =
        invitation && invitation.federationConfigId === provider.id
          ? invitation.token
          : undefined;
      return federationLinksService.start({
        federation_config_id: provider.id,
        redirect_uri: ssoCallbackUrl(),
        current_password: password,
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
      refreshOnStepUpRefusal(err);
      const status = getApiErrorStatus(err);
      if (status === 400 && invitation?.federationConfigId === provider.id) {
        // Expired, used, or not for this account: drop it so the next attempt
        // is an ordinary self-service link.
        clearInvitation();
      }
      setStartError(
        status === 401
          ? "Your current password was not accepted."
          : getApiErrorMessage(err, `Could not start linking ${provider.provider_name}.`),
      );
    },
  });

  const unlinkMutation = useMutation({
    mutationFn: (link: LinkedProvider) =>
      federationLinksService.unlink(link.id, { current_password: unlinkPassword }),
    onSuccess: () => {
      setUnlinkId(null);
      setUnlinkPassword("");
      setUnlinkError(null);
      invalidateEntity(queryClient, "my-federation-links");
    },
    onError: (err: unknown) => {
      refreshOnStepUpRefusal(err);
      const status = getApiErrorStatus(err);
      setUnlinkError(
        // For the last way in (409) the server says what to do, which depends
        // on the account: an account without a password cannot just set one.
        status === 409
          ? getApiErrorMessage(err, "This is your only way to sign in.")
          : status === 401
            ? "Your current password was not accepted."
            : getApiErrorMessage(err, "Could not remove this link."),
      );
    },
  });

  const beginLink = (provider: LinkableProvider) => {
    setLinkingId(provider.id);
    setUnlinkId(null);
    setPassword("");
    setStartError(null);
    setStepUpError(null);
  };

  const beginUnlink = (link: LinkedProvider) => {
    setUnlinkId(link.id);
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

  /** One "Confirm with …" button per linked provider that can prove a sign-in. */
  const confirmButtons = (action: StepUpAction) =>
    proofLinks.map((proof, i) => (
      <Button
        key={proof.id}
        type="button"
        size="sm"
        autoFocus={i === 0}
        disabled={stepUpMutation.isPending}
        onClick={() => {
          setStepUpError(null);
          stepUpMutation.mutate({ proof, action });
        }}
      >
        Confirm with {proof.provider_name}
      </Button>
    ));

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

      {stepUp === "unavailable" && !error && (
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
                  {stepUp === "unavailable" ? null : unlinkId !== link.id ? (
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
                      className="flex items-end gap-2"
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

          {unlinkError && (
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
                  disabled={stepUpMutation.isPending}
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

/**
 * Why this account cannot change its links, and the way to a password (the
 * server design's texts, H-134). An unknown hint gets the one that promises
 * nothing.
 */
function unavailableText(firstPassword: FirstPassword | undefined): string {
  const common =
    "None of the providers linked to this account can confirm that you signed in just now, so this change needs a password, and this account has none.";
  switch (firstPassword) {
    case "reset_mail":
      return `${common} To set one, sign out and use 'Forgot password' on the sign-in page. We will send a mail to your address.`;
    case "verify_email_first":
      return `${common} First verify your email address in your profile. Then sign out and use 'Forgot password' on the sign-in page.`;
    default:
      return `${common} You cannot set one yourself while these providers are linked. Please ask your administrator.`;
  }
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
