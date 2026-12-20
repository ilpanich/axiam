import { useState } from "react";
import { useLocation } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, Link2, Loader2, Unlink } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
import { invalidateEntity } from "@/lib/queryInvalidation";
import {
  clearInvitation,
  federationLinksService,
  peekInvitation,
  rememberPendingLink,
  type LinkableProvider,
  type LinkedProvider,
} from "@/services/federationLinks";
import { ssoCallbackUrl } from "@/services/ssoLogin";

/** What `SsoCallbackPage` hands back after completing a link. */
export interface LinkOutcomeState {
  linkedProvider?: string;
  /** The provider account that was linked (its email, or a masked subject). */
  linkedAccount?: string;
  alreadyLinked?: boolean;
}

/**
 * Profile → "Linked sign-in providers" (U-2b).
 *
 * Lists the providers linked to the signed-in account, starts a browser link
 * (the current password is asked for first — linking adds a way into the
 * account), and removes a link. The server refuses to remove the last way in.
 *
 * An administrator's invitation, carried here from the mail by `/link-provider`,
 * preselects its provider and is sent with the start request, which spends it.
 */
export function LinkedProvidersSection() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const outcome = (location.state ?? null) as LinkOutcomeState | null;

  const [invitation] = useState(peekInvitation);
  const [linking, setLinking] = useState<LinkableProvider | null>(null);
  const [password, setPassword] = useState("");
  const [startError, setStartError] = useState<string | null>(null);
  const [unlinkTarget, setUnlinkTarget] = useState<LinkedProvider | null>(null);
  const [unlinkPassword, setUnlinkPassword] = useState("");
  const [unlinkError, setUnlinkError] = useState<string | null>(null);

  const { data, isLoading, error } = useQuery({
    queryKey: ["my-federation-links"],
    queryFn: federationLinksService.listMine,
  });

  const links = data?.links ?? [];
  const linkedConfigIds = new Set(links.map((l) => l.federation_config_id));
  const linkable = (data?.providers ?? []).filter(
    (p) => p.linkable_in_browser && !linkedConfigIds.has(p.id),
  );
  const invitedProvider = invitation
    ? linkable.find((p) => p.id === invitation.federationConfigId)
    : undefined;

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
      federationLinksService.unlink(link.id, unlinkPassword),
    onSuccess: () => {
      setUnlinkTarget(null);
      setUnlinkPassword("");
      setUnlinkError(null);
      invalidateEntity(queryClient, "my-federation-links");
    },
    onError: (err: unknown) => {
      const status = getApiErrorStatus(err);
      setUnlinkError(
        status === 409
          ? "This is your only way to sign in. Set a password or add a passkey first, then remove it."
          : status === 401
            ? "Your current password was not accepted."
            : getApiErrorMessage(err, "Could not remove this link."),
      );
    },
  });

  const beginLink = (provider: LinkableProvider) => {
    setLinking(provider);
    setPassword("");
    setStartError(null);
  };

  return (
    <section className="glass-card p-6" aria-label="Linked sign-in providers">
      <div className="flex items-center gap-3 mb-5">
        <Link2 size={18} className="text-primary" aria-hidden="true" />
        <h2 className="text-base font-semibold text-foreground">Linked sign-in providers</h2>
      </div>

      {outcome?.linkedProvider && (
        <p
          role="status"
          className="mb-4 flex items-center gap-2 text-sm text-emerald-400"
        >
          <CheckCircle2 size={14} aria-hidden="true" />
          {linkOutcomeMessage(outcome.linkedProvider, outcome.linkedAccount, outcome.alreadyLinked)}
        </p>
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
                  {unlinkTarget?.id === link.id ? (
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
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setUnlinkTarget(null);
                          setUnlinkPassword("");
                          setUnlinkError(null);
                        }}
                      >
                        Cancel
                      </Button>
                    </form>
                  ) : (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Unlink ${link.provider_name}`}
                      onClick={() => {
                        setUnlinkTarget(link);
                        setUnlinkPassword("");
                        setUnlinkError(null);
                      }}
                    >
                      <Unlink size={14} aria-hidden="true" />
                      Unlink
                    </Button>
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

          {linking ? (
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
                  onClick={() => setLinking(null)}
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
