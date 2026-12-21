import { useState, useActionState } from "react";
import { getApiErrorStatus } from "@/lib/apiError";
import { Link } from "react-router";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { User, Lock, Shield, CheckCircle2, AlertCircle, Pencil, X, Loader2 } from "lucide-react";
import { authService } from "@/services/auth";
import { useAuthStore } from "@/stores/auth";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

// ---------------------------------------------------------------------------
// QUAL-06/D-16: data calls route through the canonical userService (get,
// update, listMfaMethods) instead of inline api.get/api.put — see
// services/users.ts. `User.metadata` already carries the free-form metadata
// object (backend has no `display_name` column; it lives in `metadata`), and
// `mapUserFromApi` already projects `display_name` onto the top-level field.
// ---------------------------------------------------------------------------

// CQ-F17: use canonical User type from services/users.ts
import { userService, type User as UserProfile } from "@/services/users";
import { getApiErrorMessage } from "@/lib/apiError";
import { LinkedProvidersSection } from "./LinkedProvidersSection";

// ---------------------------------------------------------------------------
// Avatar helper
// ---------------------------------------------------------------------------

function UserAvatar({ username }: { username: string }) {
  const letter = username.charAt(0).toUpperCase();
  return (
    <div
      className="h-16 w-16 rounded-full flex items-center justify-center text-2xl font-bold text-background shrink-0"
      style={{
        background: "linear-gradient(135deg, #00d4ff 0%, #a855f7 100%)",
        boxShadow: "0 0 20px rgba(0,212,255,0.3)",
      }}
      aria-hidden="true"
    >
      {letter}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Edit Profile action state
// ---------------------------------------------------------------------------

interface EditFormState {
  error: string | null;
  success: boolean;
}

// ---------------------------------------------------------------------------
// ProfilePage
// ---------------------------------------------------------------------------

export function ProfilePage() {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [verificationMessage, setVerificationMessage] = useState<string | null>(null);
  // SB-08 (audit lead N1): the email is the address a password reset is mailed
  // to, so changing it needs the current password (as changing the password
  // does), and the new address stays unverified until its link is followed.
  // Controlled, so a refused save (React resets an uncontrolled form after its
  // action) does not silently put the old address back under the new field.
  const [emailDraft, setEmailDraft] = useState("");

  const userId = useAuthStore((s) => s.user?.id);
  // `currentUser` used to be read here for the resend call's `tenant_id` and
  // `email`. The self-service endpoint reads both off the caller's own record
  // server-side, so the page no longer needs them — see `resendMutation`.

  const { data: profile, isLoading, error: loadError } = useQuery<UserProfile>({
    queryKey: ["currentUser", userId],
    queryFn: () => userService.get(userId!),
    enabled: !!userId,
  });

  const { data: mfaMethods } = useQuery({
    queryKey: ["mfaMethods", userId],
    queryFn: () => userService.listMfaMethods(userId!),
    enabled: !!userId,
  });

  // The authenticated self-service endpoint, not the public one.
  //
  // This used to call `resendVerification`, which is unauthenticated and
  // answers a constant 200 by design — so the button said "Verification email
  // sent" whether or not anything happened, and there was no way to tell from
  // the UI that it had not. It also needed `tenant_id` from the auth store and
  // failed silently when that was absent.
  //
  // `/users/me/resend-verification` reads the address off the caller's own
  // record and reports the outcome, so the three cases that actually occur are
  // now distinguishable to the person looking at the screen.
  const resendMutation = useMutation({
    mutationFn: () => authService.resendOwnVerification(),
    onSuccess: () => {
      setVerificationMessage(
        "Verification email sent. Please check your inbox — it may take a minute to arrive.",
      );
    },
    onError: (err: unknown) => {
      const status = getApiErrorStatus(err);
      setVerificationMessage(
        status === 409
          ? "This address is already verified, or this account cannot be sent a verification email."
          : status === 429
            ? "You have requested too many verification emails today. Try again tomorrow."
            : "Could not send the verification email. Try again later.",
      );
    },
  });

  // useActionState for profile edit form submission
  const [editState, editAction, editPending] = useActionState<EditFormState, FormData>(
    async (_prev, formData) => {
      const display_name = (formData.get("display_name") as string).trim();
      const email = (formData.get("email") as string).trim();
      const changingEmail = email !== "" && email !== profile?.email;
      const current_password = (formData.get("current_password") as string | null) ?? "";
      if (changingEmail && current_password === "") {
        return {
          error: "Enter your current password to change your email address.",
          success: false,
        };
      }
      try {
        // display_name has no backend column — userService.update routes it
        // into `metadata.display_name` on the wire (same convention as
        // UserDetailPage/UsersPage's edit forms: `|| undefined` to omit it
        // when cleared).
        await userService.update(userId!, {
          email: email || undefined,
          display_name: display_name || undefined,
          ...(changingEmail ? { current_password } : {}),
        });
        await queryClient.invalidateQueries({ queryKey: ["currentUser"] });
        setEditing(false);
        if (changingEmail) {
          setVerificationMessage(
            `We sent a verification link to ${email}. Password recovery is not sent to this address until you follow it.`,
          );
        }
        return { error: null, success: true };
      } catch (err) {
        const msg = getApiErrorMessage(err, "Failed to update profile.");
        return { error: msg, success: false };
      }
    },
    { error: null, success: false }
  );

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-24">
        <Loader2 className="animate-spin text-primary" size={32} />
      </div>
    );
  }

  if (loadError || !profile) {
    return (
      <div
        role="alert"
        className="flex items-center gap-2 p-4 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
      >
        <AlertCircle size={16} />
        <span>Failed to load profile. Please refresh the page.</span>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <PageHeader title="My Profile" description="Manage your account information and security settings." />

      {/* ------------------------------------------------------------------ */}
      {/* Section 1 — Profile card                                           */}
      {/* ------------------------------------------------------------------ */}
      <section className="glass-card p-6" aria-label="Profile information">
        <div className="flex items-center gap-3 mb-5">
          <User size={18} className="text-primary" aria-hidden="true" />
          <h2 className="text-base font-semibold text-foreground">Account Details</h2>
        </div>

        {!editing ? (
          /* ---- View mode ---- */
          <div className="space-y-4">
            <div className="flex items-center gap-4">
              <UserAvatar username={profile.username} />
              <div className="min-w-0">
                <p className="text-lg font-semibold text-foreground truncate">
                  {profile.display_name ?? profile.username}
                </p>
                <p className="text-sm text-muted-foreground font-mono">@{profile.username}</p>
              </div>
            </div>

            <div className="grid gap-3 pt-2">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide mb-0.5">Email</p>
                  <p className="text-sm text-foreground">{profile.email}</p>
                </div>
                {profile.email_verified ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-emerald-400/10 text-emerald-400 border border-emerald-400/20 shrink-0">
                    <CheckCircle2 size={11} aria-hidden="true" />
                    Verified
                  </span>
                ) : (
                  <div className="flex flex-col items-end gap-2 shrink-0">
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-amber-400/10 text-amber-400 border border-amber-400/20">
                      <AlertCircle size={11} aria-hidden="true" />
                      Unverified
                    </span>
                    <button
                      onClick={() => {
                        setVerificationMessage(null);
                        resendMutation.mutate();
                      }}
                      disabled={resendMutation.isPending}
                      className="text-xs text-primary hover:underline disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      {resendMutation.isPending ? "Sending..." : "Resend verification email"}
                    </button>
                  </div>
                )}
              </div>

              {profile.display_name && (
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide mb-0.5">Display Name</p>
                  <p className="text-sm text-foreground">{profile.display_name}</p>
                </div>
              )}
            </div>

            {verificationMessage && (
              <p className="text-xs text-muted-foreground bg-white/5 rounded px-3 py-2 border border-white/10">
                {verificationMessage}
              </p>
            )}

            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setEditing(true);
                setEmailDraft(profile.email);
                setVerificationMessage(null);
              }}
              className="mt-1"
            >
              <Pencil size={14} aria-hidden="true" />
              Edit Profile
            </Button>
          </div>
        ) : (
          /* ---- Edit mode ---- */
          <form action={editAction} noValidate>
            <div className="flex items-center gap-4 mb-5">
              <UserAvatar username={profile.username} />
              <div>
                <p className="text-sm font-semibold text-foreground font-mono">@{profile.username}</p>
                <p className="text-xs text-muted-foreground">Username cannot be changed</p>
              </div>
            </div>

            {editState.error && (
              <div
                role="alert"
                className="flex items-start gap-2 mb-4 p-3 rounded-md bg-destructive/10 border border-destructive/30 text-destructive text-sm"
              >
                <AlertCircle size={16} className="shrink-0 mt-0.5" />
                <span>{editState.error}</span>
              </div>
            )}

            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="display_name">Display Name</Label>
                <Input
                  id="display_name"
                  name="display_name"
                  type="text"
                  defaultValue={profile.display_name ?? ""}
                  placeholder="Your display name"
                  autoFocus
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="email">Email</Label>
                <Input
                  id="email"
                  name="email"
                  type="email"
                  value={emailDraft}
                  placeholder="you@example.com"
                  required
                  onChange={(e) => setEmailDraft(e.target.value)}
                />
              </div>
              {emailDraft.trim() !== "" && emailDraft.trim() !== profile.email && (
                <div className="space-y-2">
                  <Label htmlFor="current_password">Current password</Label>
                  <Input
                    id="current_password"
                    name="current_password"
                    type="password"
                    autoComplete="current-password"
                  />
                  <p className="text-xs text-muted-foreground">
                    Required to change your email. The new address must be verified
                    before password recovery is sent to it.
                  </p>
                </div>
              )}
            </div>

            <div className="flex gap-3 mt-5">
              <Button type="submit" disabled={editPending} size="sm">
                {editPending ? (
                  <>
                    <Loader2 size={14} className="animate-spin" aria-hidden="true" />
                    Saving…
                  </>
                ) : (
                  "Save Changes"
                )}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setEditing(false)}
                disabled={editPending}
              >
                <X size={14} aria-hidden="true" />
                Cancel
              </Button>
            </div>
          </form>
        )}
      </section>

      {/* ------------------------------------------------------------------ */}
      {/* Section 2 — Account Security card                                  */}
      {/* ------------------------------------------------------------------ */}
      <section className="glass-card p-6" aria-label="Account security">
        <div className="flex items-center gap-3 mb-5">
          <Lock size={18} className="text-primary" aria-hidden="true" />
          <h2 className="text-base font-semibold text-foreground">Account Security</h2>
        </div>

        <div className="space-y-4">
          {/* Change Password */}
          <div className="flex items-center justify-between gap-4 py-3 border-b border-white/5">
            <div>
              <p className="text-sm font-medium text-foreground">Password</p>
              <p className="text-xs text-muted-foreground mt-0.5">Update your account password</p>
            </div>
            <Button variant="outline" size="sm" asChild>
              <Link to="/profile/change-password">Change Password</Link>
            </Button>
          </div>

          {/* MFA Status */}
          <div className="flex items-center justify-between gap-4 py-3">
            <div>
              <div className="flex items-center gap-2">
                <Shield size={14} className="text-primary" aria-hidden="true" />
                <p className="text-sm font-medium text-foreground">Multi-Factor Authentication</p>
              </div>
              {mfaMethods && mfaMethods.length > 0 ? (
                <p className="text-xs text-emerald-400 mt-0.5">
                  Enabled · {mfaMethods.length} method{mfaMethods.length !== 1 ? "s" : ""}
                </p>
              ) : (
                <p className="text-xs text-amber-400 mt-0.5">Disabled — recommended for security</p>
              )}
            </div>
            <Button variant="outline" size="sm" asChild>
              <Link to="/profile/mfa">Manage MFA</Link>
            </Button>
          </div>
        </div>
      </section>

      {/* ------------------------------------------------------------------ */}
      {/* Section 3 — Linked sign-in providers (U-2b)                        */}
      {/* ------------------------------------------------------------------ */}
      <LinkedProvidersSection />
    </div>
  );
}
