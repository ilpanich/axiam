import { useState, useEffect, type ReactNode } from "react";
import { useSecondFactor } from "@/components/auth/useSecondFactor";
import { unavailableText } from "@/components/federation/unavailableText";
import { useStepUpConfirm } from "@/components/federation/useStepUpConfirm";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Shield,
  Trash2,
  Loader2,
  AlertCircle,
  KeyRound,
  Fingerprint,
  Usb,
} from "lucide-react";
import {
  webauthnService,
  isWebauthnSupported,
  classifyWebauthnError,
  webauthnErrorMessage,
  type AuthenticatorKind,
} from "@/services/webauthn";
import { authService } from "@/services/auth";
import {
  asksForSecondFactor,
  dropStepUpToken,
  heldStepUpToken,
  type AccountProof,
  type FactorProof,
} from "@/services/factorProof";
import { federationLinksService, MANAGED_ACCOUNT_MESSAGE } from "@/services/federationLinks";
import { useAuthStore } from "@/stores/auth";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DataTable } from "@/components/DataTable";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { TotpSetupPanel } from "@/components/auth/TotpSetupPanel";
import type { Column } from "@/components/DataTable";

// ---------------------------------------------------------------------------
// Types & API helpers
// ---------------------------------------------------------------------------

// CQ-F17/QUAL-06: use canonical MfaMethod type + userService methods from
// services/users.ts instead of inline api.get/api.delete (D-16).
import { userService, type MfaMethod } from "@/services/users";
import { getApiErrorMessage, getApiErrorStatus } from "@/lib/apiError";
export type { MfaMethod };

interface TotpSetupResponse {
  secret_base32: string;
  totp_uri: string;
}

// ---------------------------------------------------------------------------
// Method type badge
// ---------------------------------------------------------------------------

/**
 * C1: the server's unified `MfaMethod` view already distinguishes
 * `Totp | Passkey | SecurityKey`, so the badge does too. A user with a phone
 * passkey and a YubiKey needs to tell which row is which before deciding what
 * to remove — "WEBAUTHN" on both rows would make that guesswork.
 */
const METHOD_LABELS: Record<string, { label: string; icon: typeof KeyRound; tone: string }> = {
  totp: {
    label: "TOTP",
    icon: KeyRound,
    tone: "bg-primary/10 text-primary border-primary/20",
  },
  passkey: {
    label: "Passkey",
    icon: Fingerprint,
    tone: "bg-accent/10 text-accent border-accent/20",
  },
  securitykey: {
    label: "Security key",
    icon: Usb,
    tone: "bg-accent/10 text-accent border-accent/20",
  },
};

function MethodTypeBadge({ type }: { type: string }) {
  const key = type.toLowerCase().replace(/[^a-z]/g, "");
  const meta = METHOD_LABELS[key] ?? {
    label: type,
    icon: Fingerprint,
    tone: "bg-muted text-muted-foreground border-border",
  };
  const Icon = meta.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${meta.tone}`}
    >
      <Icon size={10} aria-hidden="true" />
      {meta.label}
    </span>
  );
}

// ---------------------------------------------------------------------------
// TOTP Setup Dialog
// ---------------------------------------------------------------------------

interface TotpSetupDialogProps {
  open: boolean;
  onClose: () => void;
  setupData: TotpSetupResponse | null;
  onConfirm: (code: string) => Promise<void>;
  isConfirming: boolean;
  confirmError: string | null;
  /** The field for the account's present second factor, if it has one. */
  factorField: ReactNode;
}

function TotpSetupDialog({
  open,
  onClose,
  setupData,
  onConfirm,
  isConfirming,
  confirmError,
  factorField,
}: TotpSetupDialogProps) {
  const [code, setCode] = useState("");

  useEffect(() => {
    if (open) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setCode("");
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [open, onClose]);

  if (!open || !setupData) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      aria-modal="true"
      role="dialog"
      aria-labelledby="totp-setup-title"
    >
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-black/60 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Panel */}
      <div className="relative z-10 glass-card w-full max-w-sm space-y-5">
        <div>
          <h2 id="totp-setup-title" className="text-lg font-semibold text-foreground">
            Set up TOTP Authenticator
          </h2>
          <p className="text-sm text-muted-foreground mt-1">
            Scan the QR code with your authenticator app, then enter the 6-digit code to confirm.
          </p>
        </div>

        {factorField && (
          <div className="space-y-2">
            <p className="text-sm text-foreground">
              Your account already has a second factor. Confirm with it first, then with the new
              code.
            </p>
            {factorField}
          </div>
        )}

        <TotpSetupPanel
          setupData={setupData}
          code={code}
          onCodeChange={setCode}
          onConfirm={onConfirm}
          error={confirmError}
          isPending={isConfirming}
          onCancel={onClose}
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// MfaManagementPage
// ---------------------------------------------------------------------------

export function MfaManagementPage() {
  const queryClient = useQueryClient();
  const userId = useAuthStore((s) => s.user?.id);
  const [deleteTarget, setDeleteTarget] = useState<MfaMethod | null>(null);
  const [totpDialogOpen, setTotpDialogOpen] = useState(false);
  const [totpSetupData, setTotpSetupData] = useState<TotpSetupResponse | null>(null);
  const [totpConfirmError, setTotpConfirmError] = useState<string | null>(null);
  // C1: WebAuthn enrolment state. `pendingKind` exists only so the two buttons
  // can show their own spinner — one shared `isPending` would spin both.
  const [webauthnError, setWebauthnError] = useState<string | null>(null);
  const [pendingKind, setPendingKind] = useState<AuthenticatorKind | null>(null);
  const webauthnSupported = isWebauthnSupported();
  // SB-08 (audit lead N1) and its wave-3 review (H1): adding, replacing or
  // removing a factor needs the current password, as changing the password
  // does — a signed-in session alone must not be able to plant or swap a
  // factor it controls. That includes the FIRST factor: a passkey signs in on
  // its own. An account whose password the organization's directory holds
  // types that one (F-03), so an empty field is never sent.
  const [currentPassword, setCurrentPassword] = useState("");
  const [stepUpError, setStepUpError] = useState<string | null>(null);
  // TA-30: an account with a factor proves one as well, with each change.
  const factor = useSecondFactor({ id: "mfa-second-factor" });
  const setupFactor = useSecondFactor({ id: "mfa-setup-second-factor" });

  // An account without a password confirms by a new sign-in at a linked
  // provider; the token comes back here through the callback page's memory.
  const { data: linked } = useQuery({
    queryKey: ["my-federation-links"],
    queryFn: federationLinksService.listMine,
  });
  const byProvider = linked?.step_up === "provider";
  const cannotConfirm = linked?.step_up === "unavailable" || (byProvider && linked?.managed);
  const [confirmed, setConfirmed] = useState(() => heldStepUpToken() !== null);
  const confirmation = useStepUpConfirm({
    links: linked?.links ?? [],
    onStart: () => setStepUpError(null),
    onError: (message) => setStepUpError(message),
  });

  const { data: methods = [], isLoading } = useQuery({
    queryKey: ["mfaMethods", userId],
    queryFn: () => userService.listMfaMethods(userId!),
    enabled: !!userId,
  });

  /**
   * The first proof to send: the typed password, or the token of a new sign-in
   * at a provider. `null` (with the reason shown) when there is neither: the
   * request is then not sent at all.
   */
  const stepUp = (): AccountProof | null => {
    const token = byProvider ? heldStepUpToken() : null;
    if (token) {
      setStepUpError(null);
      return { step_up_token: token };
    }
    if (!byProvider && currentPassword !== "") {
      setStepUpError(null);
      return { current_password: currentPassword };
    }
    setConfirmed(false);
    setStepUpError(
      byProvider || cannotConfirm
        ? "Confirm that it is you before you change your MFA methods."
        : "Enter your current password to change your MFA methods.",
    );
    return null;
  };

  /** A used proof is not kept around for the next attempt. */
  const forgetProof = () => {
    setCurrentPassword("");
    dropStepUpToken();
    setConfirmed(false);
  };

  /** After a refusal. Where only the factor was missing, nothing was spent. */
  const onRefused = (err: unknown) => {
    if (asksForSecondFactor(err)) {
      queryClient.invalidateQueries({ queryKey: ["mfaMethods"] });
    } else {
      forgetProof();
    }
  };

  const withFactor = (proof: AccountProof, factor_proof?: FactorProof): AccountProof =>
    factor_proof ? { ...proof, factor_proof } : proof;

  const deleteMutation = useMutation({
    mutationFn: async ({ id, proof }: { id: string; proof: AccountProof }) =>
      userService.deleteMfaMethod(userId!, id, withFactor(proof, await factor.collect())),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["mfaMethods"] });
      setDeleteTarget(null);
      forgetProof();
    },
    onError: (err) => {
      if (!factor.failure(err)) onRefused(err);
    },
  });

  const setupMutation = useMutation({
    mutationFn: authService.enrollMfa,
    onSuccess: (data) => {
      setTotpSetupData(data);
      setTotpConfirmError(null);
      setupFactor.clear();
      setTotpDialogOpen(true);
    },
  });

  const confirmMutation = useMutation({
    mutationFn: async ({ code, proof }: { code: string; proof: AccountProof }) =>
      authService.confirmMfa(code, withFactor(proof, await setupFactor.collect())),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["mfaMethods"] });
      setTotpDialogOpen(false);
      setTotpSetupData(null);
      forgetProof();
    },
    onError: (err) => {
      const notProven = setupFactor.failure(err);
      if (notProven) {
        setTotpConfirmError(notProven);
        return;
      }
      onRefused(err);
      setTotpConfirmError(
        getApiErrorMessage(err, "Invalid or expired code. Please try again.")
      );
    },
  });

  const enrolMutation = useMutation({
    // The present factor first: the new key is made only when it was proven.
    mutationFn: async ({
      name,
      kind,
      proof,
    }: {
      name: string;
      kind: AuthenticatorKind;
      proof: AccountProof;
    }) => webauthnService.register(name, kind, withFactor(proof, await factor.collect())),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["mfaMethods"] });
      setWebauthnError(null);
      setPendingKind(null);
      forgetProof();
    },
    onError: (err) => {
      // A refusal from the server (a missing or wrong current password) is an
      // HTTP error with a body, not a ceremony failure: show what it says.
      if (getApiErrorStatus(err) !== undefined) {
        onRefused(err);
        setWebauthnError(getApiErrorMessage(err));
        setPendingKind(null);
        return;
      }
      // Every ceremony failure arrives as a DOMException whose `name` is the
      // only machine-readable part; the service classifies it so this page
      // does not have to know that "NotAllowedError" means "cancelled or
      // timed out, and the spec will not tell you which".
      setWebauthnError(
        factor.failure(err) ?? webauthnErrorMessage(classifyWebauthnError(err)),
      );
      setPendingKind(null);
    },
  });

  const startEnrolment = (kind: AuthenticatorKind) => {
    setWebauthnError(null);
    const proof = stepUp();
    if (proof === null) return;
    setPendingKind(kind);
    // A default name the user can recognise later. Both kinds land in the same
    // credential list, so the name is what tells "my laptop" from "my YubiKey".
    const existing = methods.filter(
      (m) => m.method_type.toLowerCase() !== "totp",
    ).length;
    const label = kind === "platform" ? "Passkey" : "Security key";
    enrolMutation.mutate({
      name: existing > 0 ? `${label} ${existing + 1}` : label,
      kind,
      proof,
    });
  };

  const handleConfirmTotp = async (code: string) => {
    setTotpConfirmError(null);
    const proof = stepUp();
    if (proof === null) {
      setTotpConfirmError(
        byProvider
          ? "Close this and confirm with your provider again to set up your authenticator."
          : "Enter your current password on the page to set up your authenticator.",
      );
      return;
    }
    confirmMutation.mutate({ code, proof });
  };

  const columns: Column<MfaMethod>[] = [
    {
      key: "method_type",
      header: "Type",
      render: (row) => <MethodTypeBadge type={row.method_type} />,
      width: "w-28",
    },
    {
      key: "name",
      header: "Name",
    },
    {
      key: "algorithm",
      header: "Algorithm",
      render: (row) => (
        <span className="text-muted-foreground text-xs font-mono">
          {row.algorithm ?? "—"}
        </span>
      ),
      width: "w-28",
    },
    {
      key: "created_at",
      header: "Added",
      render: (row) => (
        <span className="text-muted-foreground text-xs">
          {new Date(row.created_at).toLocaleDateString()}
        </span>
      ),
      width: "w-32",
    },
    {
      key: "actions",
      header: "",
      render: (row) => (
        <button
          onClick={() => setDeleteTarget(row)}
          className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded text-destructive/80 hover:text-destructive hover:bg-destructive/10 transition-colors"
          aria-label={`Remove ${row.name}`}
        >
          <Trash2 size={12} aria-hidden="true" />
          Remove
        </button>
      ),
      width: "w-20",
    },
  ];

  return (
    <div className="space-y-6 max-w-2xl">
      <PageHeader
        title="MFA Methods"
        description="Manage your multi-factor authentication methods. Registering any
          one of them — an authenticator app, a passkey or a security key — makes a
          second factor required every time you sign in. A change signs you out everywhere
          else, and we send you a mail about it."
      />

      {/* ------------------------------------------------------------------ */}
      {/* Registered methods                                                  */}
      {/* ------------------------------------------------------------------ */}
      <section aria-label="Registered MFA methods">
        <div className="flex items-center gap-3 mb-4">
          <Shield size={16} className="text-primary" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-foreground uppercase tracking-wide">
            Registered Methods
          </h2>
        </div>
        <DataTable
          columns={columns}
          data={methods}
          getRowKey={(row) => row.method_id}
          isLoading={isLoading}
          emptyMessage="No MFA methods registered. Add one below for better security."
        />
      </section>

      {/* ------------------------------------------------------------------ */}
      {/* Step-up (SB-08)                                                     */}
      {/* ------------------------------------------------------------------ */}
      <section className="glass-card p-5" aria-label="Confirm it's you">
        <div className="space-y-4">
          {cannotConfirm ? (
            <p role="status" className="text-sm text-foreground">
              {linked?.managed
                ? `${MANAGED_ACCOUNT_MESSAGE} An administrator can also reset your MFA methods.`
                : unavailableText(linked?.first_password)}
            </p>
          ) : byProvider ? (
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                {confirmed
                  ? "You signed in again. That confirms one change, within five minutes."
                  : "Adding, replacing or removing a method needs a new sign-in at a provider linked to your account, so that a signed-in session alone cannot change how this account is protected."}
              </p>
              {!confirmed && (
                <div className="flex flex-wrap gap-2">
                  {confirmation.buttons({ kind: "factors" })}
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              <Label htmlFor="mfa-current-password">Current password</Label>
              <p className="text-sm text-muted-foreground">
                Adding, replacing or removing a method needs your current password, so that a
                signed-in session alone cannot change how this account is protected. If your
                organization's directory manages your password, enter your directory password.
              </p>
              <Input
                id="mfa-current-password"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => {
                  setCurrentPassword(e.target.value);
                  setStepUpError(null);
                }}
              />
            </div>
          )}
          {factor.needed && !cannotConfirm && (
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                Your account has a second factor, so a change needs that as well. If you no longer
                have it, ask your administrator to reset your MFA methods.
              </p>
              {factor.field}
            </div>
          )}
          {stepUpError && (
            <p role="alert" className="text-sm text-destructive">
              {stepUpError}
            </p>
          )}
        </div>
      </section>

      {/* ------------------------------------------------------------------ */}
      {/* Add TOTP                                                            */}
      {/* ------------------------------------------------------------------ */}
      <section className="glass-card p-5" aria-label="Add TOTP authenticator">
        <div className="flex items-center gap-3 mb-3">
          <KeyRound size={16} className="text-primary" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-foreground">Authenticator App (TOTP)</h2>
        </div>
        <p className="text-sm text-muted-foreground mb-4">
          Use an authenticator app (Google Authenticator, Authy, 1Password, etc.) to generate
          time-based one-time passwords.
        </p>
        {setupMutation.isError && (
          <div
            role="alert"
            className="flex items-start gap-2 mb-3 p-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
          >
            <AlertCircle size={14} className="shrink-0 mt-0.5" />
            <span>Failed to start TOTP setup. Please try again.</span>
          </div>
        )}
        <Button
          onClick={() => {
            // Ask for the step-up before the dialog opens over the field.
            if (stepUp() === null) return;
            setupMutation.mutate();
          }}
          disabled={setupMutation.isPending}
          size="sm"
        >
          {setupMutation.isPending ? (
            <>
              <Loader2 size={14} className="animate-spin" aria-hidden="true" />
              Setting up…
            </>
          ) : (
            "Set up TOTP Authenticator"
          )}
        </Button>
      </section>

      {/* ------------------------------------------------------------------ */}
      {/* Passkeys & security keys (C1)                                       */}
      {/* ------------------------------------------------------------------ */}
      <section className="glass-card p-5" aria-label="Passkeys and security keys">
        <div className="flex items-center gap-3 mb-3">
          <Fingerprint size={16} className="text-accent" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-foreground">Passkeys &amp; security keys</h2>
        </div>
        <p className="text-sm text-muted-foreground mb-4">
          Sign in with Touch&nbsp;ID, Face&nbsp;ID, Windows&nbsp;Hello, or a hardware
          security key instead of typing a code. Both are phishing-resistant: they
          only work on this site, so a lookalike page cannot use them.
        </p>
        <p className="text-sm text-muted-foreground mb-4">
          Registering one turns on multi-factor authentication for this account,
          the same way confirming an authenticator app does — your password alone
          will no longer sign you in.
        </p>

        {!webauthnSupported ? (
          // Feature detection rather than letting a click fail: a browser
          // without WebAuthn cannot be talked into having it, so offering the
          // button would only produce an error the user cannot act on.
          <p
            role="note"
            className="flex items-start gap-2 p-3 rounded-md bg-muted/40 border border-border text-sm text-muted-foreground"
          >
            <AlertCircle size={14} className="shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              This browser does not support passkeys. Try a recent version of Chrome,
              Safari, Edge or Firefox — your other sign-in methods still work here.
            </span>
          </p>
        ) : (
          <>
            {webauthnError && (
              <div
                role="alert"
                className="flex items-start gap-2 mb-3 p-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
              >
                <AlertCircle size={14} className="shrink-0 mt-0.5" aria-hidden="true" />
                <span>{webauthnError}</span>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <Button
                onClick={() => startEnrolment("platform")}
                disabled={enrolMutation.isPending}
                size="sm"
              >
                {enrolMutation.isPending && pendingKind === "platform" ? (
                  <>
                    <Loader2 size={14} className="animate-spin" aria-hidden="true" />
                    Waiting for your device…
                  </>
                ) : (
                  <>
                    <Fingerprint size={14} aria-hidden="true" />
                    Add a passkey
                  </>
                )}
              </Button>
              <Button
                onClick={() => startEnrolment("cross-platform")}
                disabled={enrolMutation.isPending}
                size="sm"
                variant="outline"
              >
                {enrolMutation.isPending && pendingKind === "cross-platform" ? (
                  <>
                    <Loader2 size={14} className="animate-spin" aria-hidden="true" />
                    Waiting for your key…
                  </>
                ) : (
                  <>
                    <Usb size={14} aria-hidden="true" />
                    Add a security key
                  </>
                )}
              </Button>
            </div>
          </>
        )}
      </section>

      {/* Confirm delete dialog */}
      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => {
          setDeleteTarget(null);
          setStepUpError(null);
          deleteMutation.reset();
        }}
        onConfirm={() => {
          if (!deleteTarget) return;
          const proof = stepUp();
          if (proof === null) return;
          deleteMutation.mutate({ id: deleteTarget.method_id, proof });
        }}
        title="Remove MFA Method"
        description={`Remove "${deleteTarget?.name ?? "this method"}"? You can re-add it later.`}
        isLoading={deleteMutation.isPending}
        confirmLabel="Remove"
        error={
          stepUpError ??
          (deleteMutation.isError
            ? (factor.failure(deleteMutation.error) ?? getApiErrorMessage(deleteMutation.error))
            : null)
        }
      />

      {/* TOTP Setup Dialog */}
      <TotpSetupDialog
        open={totpDialogOpen}
        onClose={() => {
          setTotpDialogOpen(false);
          setTotpSetupData(null);
          setTotpConfirmError(null);
        }}
        setupData={totpSetupData}
        onConfirm={handleConfirmTotp}
        isConfirming={confirmMutation.isPending}
        confirmError={totpConfirmError}
        factorField={setupFactor.field}
      />
    </div>
  );
}
