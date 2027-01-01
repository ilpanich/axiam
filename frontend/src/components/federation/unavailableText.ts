import type { FirstPassword } from "@/services/federationLinks";

/**
 * Why an account without a password cannot confirm a change, and the way to a
 * password (the server design's texts, H-134). An unknown hint gets the one
 * that promises nothing.
 */
export function unavailableText(firstPassword: FirstPassword | undefined): string {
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
