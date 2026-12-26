import { useMutation } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { getApiErrorMessage } from "@/lib/apiError";
import {
  federationLinksService,
  rememberPendingStepUp,
  type LinkedProvider,
  type StepUpAction,
} from "@/services/federationLinks";
import { ssoCallbackUrl } from "@/services/ssoLogin";

export interface StepUpTexts {
  /** The button for one linked provider. */
  confirmWith: (provider: string) => string;
  startFailed: (provider: string) => string;
  storageBlocked: string;
}

const ENGLISH: StepUpTexts = {
  confirmWith: (provider) => `Confirm with ${provider}`,
  startFailed: (provider) => `Could not start confirming with ${provider}.`,
  storageBlocked:
    "Your browser is blocking this site's storage, which is needed to finish after you sign in again.",
};

/**
 * "Confirm with <provider>": a new sign-in at a linked provider before `action`
 * (H-134). One button per link that can prove a sign-in; the return comes back
 * to `/auth/sso/callback`.
 */
export function useStepUpConfirm({
  links,
  onStart,
  onError,
  texts = ENGLISH,
}: {
  links: LinkedProvider[];
  onStart: () => void;
  onError: (message: string, err?: unknown) => void;
  texts?: StepUpTexts;
}) {
  const mutation = useMutation({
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
      if (authorizeUrl) window.location.assign(authorizeUrl);
      else onError(texts.storageBlocked);
    },
    onError: (err: unknown, vars) => {
      onError(getApiErrorMessage(err, texts.startFailed(vars.proof.provider_name)), err);
    },
  });

  const buttons = (action: StepUpAction) =>
    links
      .filter((l) => l.can_step_up)
      .map((proof, i) => (
        <Button
          key={proof.id}
          type="button"
          size="sm"
          autoFocus={i === 0}
          disabled={mutation.isPending}
          onClick={() => {
            onStart();
            mutation.mutate({ proof, action });
          }}
        >
          {texts.confirmWith(proof.provider_name)}
        </Button>
      ));

  return { isPending: mutation.isPending, buttons };
}
