import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { gdprService, type ConsentRecord } from "@/services/gdpr";
import { useToast } from "@/hooks/useToast";
import { getApiErrorMessage } from "@/lib/apiError";
import { formatDate } from "@/lib/utils";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { SectionCard } from "@/components/shared";
import { Button } from "@/components/ui/button";

/** `consent_type` of a consent given to one application: this and its id. */
const CONSENT_PREFIX = "oidc_scope_release:";
/** `version` of a consent that lets a self-registered application act at all. */
const CLIENT_PREFIX = "client:";

interface ApplicationConsent {
  clientId: string;
  scopes: string[];
  resources: string[];
  since: string;
  /** Its access rests on the consent, and ends with it. */
  external: boolean;
}

/**
 * One entry per application: a withdrawal takes back every scope set it was
 * given, so separate rows would offer a choice that does not exist.
 */
function byApplication(records: ConsentRecord[]): ApplicationConsent[] {
  const found = new Map<string, ApplicationConsent>();
  for (const { consent_type, version, accepted_at, withdrawable } of records) {
    if (!withdrawable || !consent_type.startsWith(CONSENT_PREFIX)) continue;
    const clientId = consent_type.slice(CONSENT_PREFIX.length);
    const external = version.startsWith(CLIENT_PREFIX);
    // A quoted part is the RFC 8707 target the consent was given for.
    const parts = (external ? version.slice(CLIENT_PREFIX.length) : version)
      .split(" ")
      .filter(Boolean);
    const scopes = parts.filter((part) => !part.startsWith('"'));
    const resources = parts
      .filter((part) => part.startsWith('"'))
      .map((part) => part.replaceAll('"', ""));
    const seen = found.get(clientId);
    found.set(clientId, {
      clientId,
      scopes: [...new Set([...(seen?.scopes ?? []), ...scopes])],
      resources: [...new Set([...(seen?.resources ?? []), ...resources])],
      since:
        seen && Date.parse(seen.since) < Date.parse(accepted_at)
          ? seen.since
          : accepted_at,
      external: external || (seen?.external ?? false),
    });
  }
  return [...found.values()];
}

function ApplicationRow({
  consent,
  onWithdraw,
}: {
  consent: ApplicationConsent;
  onWithdraw: (name: string) => void;
}) {
  // The client may be gone, or the lookup may fail; its id still names it.
  const { data: client } = useQuery({
    queryKey: ["consent-client", consent.clientId],
    queryFn: () => gdprService.consentClient(consent.clientId),
    retry: false,
  });
  const name = client?.name || consent.clientId;

  return (
    <li className="flex flex-col sm:flex-row sm:items-center gap-3 py-3 border-b border-white/10 last:border-0">
      <div className="flex-1 min-w-0 text-sm">
        <p className="font-medium text-foreground break-words">{name}</p>
        {name !== consent.clientId && (
          <p className="text-muted-foreground break-all">{consent.clientId}</p>
        )}
        {client?.verified === false && (
          <p className="text-muted-foreground">
            This application registered itself. Nobody has checked its name.
          </p>
        )}
        <p className="text-muted-foreground break-words">
          {consent.scopes.length > 0
            ? `Allowed: ${consent.scopes.join(", ")}. `
            : ""}
          {consent.resources.length > 0
            ? `For: ${consent.resources.join(", ")}. `
            : ""}
          Since {formatDate(consent.since)}
        </p>
      </div>
      <Button
        variant="outline"
        aria-label={`Withdraw consent for ${name}`}
        onClick={() => onWithdraw(name)}
      >
        Withdraw
      </Button>
    </li>
  );
}

/** The consents the signed-in user gave to applications, each withdrawable. */
export function ApplicationConsents() {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [selected, setSelected] = useState<
    (ApplicationConsent & { name: string }) | null
  >(null);

  const consents = useQuery({
    queryKey: ["account-consents"],
    queryFn: () => gdprService.listConsents(),
  });
  const applications = Array.isArray(consents.data)
    ? byApplication(consents.data)
    : [];

  const withdraw = useMutation({
    mutationFn: (clientId: string) =>
      gdprService.withdrawScopeConsent(clientId),
    onSuccess: () => {
      setSelected(null);
      void queryClient.invalidateQueries({ queryKey: ["account-consents"] });
      toast({ description: "Consent withdrawn." });
    },
    // A failure stays in the dialog and the row stays listed: the server may
    // have got half way, and repeating the withdrawal completes it.
  });

  return (
    <SectionCard title="Applications you allowed">
      <p className="text-sm text-muted-foreground mb-4">
        Applications you gave your consent to. Withdrawing it stops the release
        of your data to the application. If the application registered itself, it
        also ends its access to your account; an access token it already holds
        works until it expires.
      </p>
      {consents.isPending ? (
        <p role="status" className="text-sm text-muted-foreground">
          <Loader2 size={16} className="inline animate-spin" aria-hidden="true" />{" "}
          Loading your consents...
        </p>
      ) : consents.isError ? (
        <div className="space-y-3">
          <p role="alert" className="text-sm text-destructive">
            Your consents could not be loaded.
          </p>
          <Button variant="outline" onClick={() => void consents.refetch()}>
            Load consents again
          </Button>
        </div>
      ) : applications.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          You have not given your consent to any application.
        </p>
      ) : (
        <ul>
          {applications.map((consent) => (
            <ApplicationRow
              key={consent.clientId}
              consent={consent}
              onWithdraw={(name) => {
                withdraw.reset();
                setSelected({ ...consent, name });
              }}
            />
          ))}
        </ul>
      )}

      <ConfirmDialog
        open={selected !== null}
        onClose={() => setSelected(null)}
        onConfirm={() => selected && withdraw.mutate(selected.clientId)}
        title="Withdraw consent"
        description={
          selected?.external
            ? `${selected.name} loses its access to your account and has to ask you again. An access token it already holds works until it expires.`
            : `${selected?.name ?? ""} no longer receives this data from your account. You stay signed in to it.`
        }
        confirmLabel="Withdraw"
        isLoading={withdraw.isPending}
        error={withdraw.isError ? getApiErrorMessage(withdraw.error) : null}
      />
    </SectionCard>
  );
}
