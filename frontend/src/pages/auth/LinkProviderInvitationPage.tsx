import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { AlertCircle, Link2 } from "lucide-react";

import { PublicLayout } from "@/components/layout/PublicLayout";
import { Button } from "@/components/ui/button";
import { parseInvitation, rememberInvitation } from "@/services/federationLinks";

/**
 * Where an administrator's "link a sign-in provider" mail lands (U-2b).
 *
 * The link is `/link-provider?provider=<config id>#invitation=<token>`. The
 * token rides in the fragment so it never reaches a server log or a
 * `Referer`. This page reads both values, keeps them for this tab, removes them
 * from the address bar, and sends the person to their profile — through the
 * sign-in page if they have no session. Nothing is linked here: the profile
 * asks for the current password, and the server spends the invitation only
 * when the signed-in account it was issued for starts the link.
 */
export function LinkProviderInvitationPage() {
  const [searchParams] = useSearchParams();
  // Read once, on first render, while the values are still in the URL.
  const [invitation] = useState(() =>
    parseInvitation(
      searchParams.get("provider"),
      new URLSearchParams(window.location.hash.replace(/^#/, "")).get("invitation"),
    ),
  );
  const valid = invitation !== null;

  useEffect(() => {
    // Keep it for this tab, then take the token out of the address bar.
    if (invitation) rememberInvitation(invitation);
    window.history.replaceState(null, "", window.location.pathname);
  }, [invitation]);

  return (
    <PublicLayout>
      {valid ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2 text-sm text-foreground">
            <Link2 size={16} className="mt-0.5 shrink-0 text-primary" aria-hidden="true" />
            <p>
              You were invited to link a sign-in provider to your account. Continue to your
              profile to finish. If you are not signed in, sign in first and then open
              Profile — the invitation is kept in this browser tab.
            </p>
          </div>
          <Button asChild className="w-full">
            <Link to="/profile">Continue to your profile</Link>
          </Button>
        </div>
      ) : (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
        >
          <AlertCircle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            This invitation link is incomplete. Open it again from the email, or link the
            provider from your profile.
          </span>
        </div>
      )}
    </PublicLayout>
  );
}
