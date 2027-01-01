import api from "@/lib/api";
import { actingTenantConfig } from "@/lib/activeTenant";

/** The wire values of the backend's `TemplateKind`. */
export type TemplateKind =
  | "activation"
  | "password_reset"
  | "mfa_setup_reminder"
  | "admin_notification"
  | "deletion_scheduled"
  | "export_ready"
  | "ciba_approval"
  | "email_change_notice"
  | "federation_linked"
  | "federation_link_invitation"
  | "federation_unlinked"
  | "password_changed"
  | "sign_in_factor_changed";

export const TEMPLATE_KIND_LABELS: Record<TemplateKind, string> = {
  activation: "Account activation",
  password_reset: "Password reset",
  mfa_setup_reminder: "MFA setup reminder",
  admin_notification: "Administrator notification",
  deletion_scheduled: "Account deletion scheduled",
  export_ready: "Data export ready",
  ciba_approval: "Sign-in approval (CIBA)",
  email_change_notice: "Email address changed",
  federation_linked: "Sign-in provider linked",
  federation_link_invitation: "Invitation to link a provider",
  federation_unlinked: "Sign-in provider unlinked",
  password_changed: "Password changed",
  sign_in_factor_changed: "Second factor added or removed",
};

export type TemplateSource = "tenant" | "organization" | "builtin";

export interface TemplateTexts {
  subject: string;
  html_body: string;
  text_body: string;
}

/** The effective template of one kind, at one level. */
export interface EmailTemplateView extends TemplateTexts {
  kind: TemplateKind;
  source: TemplateSource;
  placeholders: string[];
  required_placeholders: string[];
  updated_at?: string;
}

/** Which level's templates are being edited. */
export type TemplateScope =
  | { level: "organization"; orgId: string }
  | { level: "tenant"; tenantId: string };

function base(scope: TemplateScope): string {
  return scope.level === "organization"
    ? `/api/v1/organizations/${scope.orgId}/email-templates`
    : `/api/v1/tenants/${scope.tenantId}/email-templates`;
}

/** A tenant's requests name the tenant, as the panels beside this one do. */
function config(scope: TemplateScope) {
  return scope.level === "tenant"
    ? actingTenantConfig(scope.tenantId)
    : undefined;
}

export const emailTemplateService = {
  list: (scope: TemplateScope): Promise<EmailTemplateView[]> =>
    api
      .get<EmailTemplateView[]>(base(scope), config(scope))
      .then((r) => r.data),

  get: (scope: TemplateScope, kind: TemplateKind): Promise<EmailTemplateView> =>
    api
      .get<EmailTemplateView>(`${base(scope)}/${kind}`, config(scope))
      .then((r) => r.data),

  set: (
    scope: TemplateScope,
    kind: TemplateKind,
    texts: TemplateTexts
  ): Promise<EmailTemplateView> =>
    api
      .put<EmailTemplateView>(`${base(scope)}/${kind}`, texts, config(scope))
      .then((r) => r.data),

  /** Back to the inherited texts. */
  reset: (scope: TemplateScope, kind: TemplateKind): Promise<void> =>
    api.delete(`${base(scope)}/${kind}`, config(scope)).then(() => undefined),
};

export type TemplateFieldErrors = Partial<Record<keyof TemplateTexts, string>>;

/**
 * The server's refusal of a save, split by field. It reads
 * `…Invalid email template: <field>: <rule>; <field>: <rule>`. `null` when the
 * message is anything else, which the form then shows whole.
 */
export function parseTemplateErrors(
  message: string
): TemplateFieldErrors | null {
  const marker = "Invalid email template: ";
  const at = message.indexOf(marker);
  if (at < 0) return null;
  const errors: TemplateFieldErrors = {};
  let last: keyof TemplateTexts | undefined;
  for (const part of message.slice(at + marker.length).split("; ")) {
    const match = /^(subject|html_body|text_body): ([\s\S]+)$/.exec(part);
    if (match) {
      last = match[1] as keyof TemplateTexts;
      const before = errors[last];
      errors[last] = before ? `${before}; ${match[2]}` : match[2];
    } else if (last) {
      // A rule that itself contains "; " (the list of allowed placeholders).
      errors[last] += `; ${part}`;
    } else {
      return null;
    }
  }
  return errors;
}
