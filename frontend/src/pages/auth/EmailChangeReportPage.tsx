import { useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { ShieldAlert, CheckCircle2, MailOpen } from "lucide-react";
import { PublicLayout } from "@/components/layout/PublicLayout";
import { Button } from "@/components/ui/button";
import { accountLockReportService } from "@/services/accountLockReports";

type PageState = "confirm" | "sending" | "done";

/**
 * Landing page of the "this wasn't me" link in an email-change notice (O-7).
 *
 * Opening the page does nothing: mail scanners fetch links, and a fetch must
 * not lock an account. Only the button sends the report. Whatever the link was
 * worth (live, spent, expired, forged) the server answers the same, and so does
 * this page, so it tells nobody whether an account exists.
 */
export function EmailChangeReportPage() {
  const [searchParams] = useSearchParams();
  const { hash } = useLocation();
  const tenantId = searchParams.get("tenant_id");
  const changeId = searchParams.get("change_id");
  // O-7b: the secret travels in the fragment (`#token=`), which the browser
  // never sends to a server, so no access log or proxy sees it. Links mailed
  // before that change carried it in the query; they are still honoured.
  const token =
    new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash).get("token") ??
    searchParams.get("token");
  const complete = Boolean(tenantId && changeId && token);
  const [state, setState] = useState<PageState>("confirm");

  async function report() {
    if (!tenantId || !changeId || !token) return;
    setState("sending");
    try {
      await accountLockReportService.reportEmailChange(tenantId, changeId, token);
    } catch {
      // Deliberately the same outcome: the page must not distinguish cases.
    }
    window.history.replaceState({}, document.title, window.location.pathname);
    setState("done");
  }

  return (
    <PublicLayout>
      {!complete && (
        <div className="text-center space-y-4">
          <div className="flex justify-center">
            <div className="h-14 w-14 rounded-full bg-muted/20 border border-muted/30 flex items-center justify-center">
              <MailOpen size={28} className="text-muted-foreground" />
            </div>
          </div>
          <h2 className="text-lg font-semibold text-foreground">Incomplete link</h2>
          <p className="text-sm text-muted-foreground">
            Please open the link exactly as it appears in the notice you received.
          </p>
        </div>
      )}

      {complete && state !== "done" && (
        <div className="text-center space-y-4">
          <div className="flex justify-center">
            <div className="h-14 w-14 rounded-full bg-amber-400/10 border border-amber-400/30 flex items-center justify-center">
              <ShieldAlert size={28} className="text-amber-400" />
            </div>
          </div>
          <div>
            <h2 className="text-lg font-semibold text-foreground">
              Didn&apos;t change your email address?
            </h2>
            <p className="text-sm text-muted-foreground mt-2">
              If you did not ask for this change, report it. The account will be
              locked, signed out everywhere, its password and sign-in factors
              (authenticator apps, passkeys) removed, and moved back to this
              address where possible. An administrator will then review the
              report and help you back in.
            </p>
          </div>
          <Button className="w-full" onClick={report} disabled={state === "sending"}>
            Lock my account and report the change
          </Button>
          <p className="text-xs text-muted-foreground">
            If you made the change yourself, you can close this page.
          </p>
        </div>
      )}

      {state === "done" && (
        <div className="text-center space-y-4">
          <div className="flex justify-center">
            <div className="h-14 w-14 rounded-full bg-emerald-400/10 border border-emerald-400/30 flex items-center justify-center">
              <CheckCircle2 size={28} className="text-emerald-400" />
            </div>
          </div>
          <h2 className="text-lg font-semibold text-foreground">Thank you</h2>
          <p className="text-sm text-muted-foreground">
            Your report has been received. If the link was valid, the account is
            now locked. An administrator of your organization will review the
            report and confirm who you are through a channel they already know,
            such as your manager or a phone number on record, before helping
            you back in. Nobody will ask you for a password.
          </p>
          <Button asChild variant="outline" className="w-full">
            <Link to="/login">Back to Login</Link>
          </Button>
        </div>
      )}
    </PublicLayout>
  );
}
