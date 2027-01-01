//! Email template engine — built-in defaults, rendering, resolution.
//!
//! Templates use `{{placeholder}}` syntax. Resolution order:
//! tenant custom → org custom → built-in default.

use std::collections::HashMap;

use axiam_core::models::email_template::{EmailTemplate, TemplateKind};
use axiam_core::models::settings::SettingsScope;
use chrono::Utc;
use uuid::Uuid;

use crate::message::EmailMessage;

// -----------------------------------------------------------------------
// Placeholder constants
// -----------------------------------------------------------------------

pub const PH_USERNAME: &str = "username";
pub const PH_EMAIL: &str = "email";
pub const PH_TENANT_NAME: &str = "tenant_name";
pub const PH_ORG_NAME: &str = "org_name";
pub const PH_ACTION_URL: &str = "action_url";
pub const PH_EXPIRY_TIME: &str = "expiry_time";

/// A map of placeholder names to values for template rendering.
pub type TemplateContext = HashMap<String, String>;

// -----------------------------------------------------------------------
// Rendering
// -----------------------------------------------------------------------

/// Replace all `{{key}}` placeholders with values from the context.
///
/// Uses single-pass rendering to prevent template injection: values
/// inserted from the context are never re-processed for further
/// placeholder expansion.  Unknown placeholders are left as-is.
///
/// When `html_escape` is `true`, context values are HTML-escaped
/// (`<`, `>`, `&`, `"`, `'`) before insertion. This MUST be used
/// for HTML body rendering to prevent XSS/injection from
/// user-controlled values like usernames.
pub fn render(template: &str, context: &TemplateContext) -> String {
    render_inner(template, context, false)
}

/// Like [`render`], but HTML-escapes all substituted values.
pub fn render_html(template: &str, context: &TemplateContext) -> String {
    render_inner(template, context, true)
}

fn render_inner(template: &str, context: &TemplateContext, html_escape: bool) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        output.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let key = &after_open[..end];
            if let Some(value) = context.get(key) {
                if html_escape {
                    output.push_str(&escape_html(value));
                } else {
                    output.push_str(value);
                }
            } else {
                // Unknown placeholder — preserve verbatim.
                output.push_str("{{");
                output.push_str(key);
                output.push_str("}}");
            }
            rest = &after_open[end + 2..];
        } else {
            // Unclosed `{{` — emit as literal text.
            output.push_str("{{");
            rest = after_open;
        }
    }
    output.push_str(rest);
    output
}

/// Escape the five HTML-significant characters to their entity form.
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Strip CR and LF characters from a rendered email header value.
///
/// Email headers are line-delimited; injecting `\r` or `\n` into a
/// subject (or other single-line header) can cause header injection
/// attacks.  This function removes those characters entirely.
fn sanitize_header(value: &str) -> String {
    value.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

/// Render a resolved template into an `EmailMessage` ready for delivery.
///
/// HTML body values are HTML-escaped to prevent injection from
/// user-controlled context values. Text body and subject are
/// rendered without escaping (plain-text has no injection risk).
/// The subject is additionally sanitized to strip CR/LF characters,
/// preventing email header injection via user-controlled values.
pub fn render_email(template: &EmailTemplate, to: &str, context: &TemplateContext) -> EmailMessage {
    EmailMessage {
        to: to.to_string(),
        subject: sanitize_header(&render(&template.subject, context)),
        html_body: Some(render_html(&template.html_body, context)),
        text_body: Some(render(&template.text_body, context)),
    }
}

// -----------------------------------------------------------------------
// Resolution
// -----------------------------------------------------------------------

/// Resolve the effective template: tenant → org → built-in default.
pub fn resolve_template(
    kind: TemplateKind,
    org_template: Option<&EmailTemplate>,
    tenant_template: Option<&EmailTemplate>,
) -> EmailTemplate {
    if let Some(t) = tenant_template {
        return t.clone();
    }
    if let Some(t) = org_template {
        return t.clone();
    }
    builtin_template(kind)
}

// -----------------------------------------------------------------------
// Built-in defaults
// -----------------------------------------------------------------------

/// Return the built-in default template for the given kind.
///
/// Built-in templates use `Uuid::nil()` as ID to signal they are
/// not stored in the database.
pub fn builtin_template(kind: TemplateKind) -> EmailTemplate {
    let now = Utc::now();
    let (subject, html, text) = match kind {
        TemplateKind::Activation => (
            "Activate your {{tenant_name}} account",
            r#"<!DOCTYPE html>
<html><body>
<h1>Welcome, {{username}}!</h1>
<p>Please activate your <strong>{{tenant_name}}</strong> account by clicking the link below:</p>
<p><a href="{{action_url}}">Activate Account</a></p>
<p>This link expires at {{expiry_time}}.</p>
<p>If you did not create this account, you can safely ignore this email.</p>
</body></html>"#,
            "Welcome, {{username}}!\n\n\
             Please activate your {{tenant_name}} account by visiting:\n\
             {{action_url}}\n\n\
             This link expires at {{expiry_time}}.\n\n\
             If you did not create this account, ignore this email.",
        ),
        TemplateKind::PasswordReset => (
            "Reset your password for {{tenant_name}}",
            r#"<!DOCTYPE html>
<html><body>
<h1>Password Reset</h1>
<p>Hi {{username}},</p>
<p>We received a request to reset your password for <strong>{{tenant_name}}</strong>.</p>
<p><a href="{{action_url}}">Reset Password</a></p>
<p>This link expires at {{expiry_time}}.</p>
<p>If you did not request this, you can safely ignore this email.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             We received a request to reset your password for {{tenant_name}}.\n\
             Visit: {{action_url}}\n\n\
             This link expires at {{expiry_time}}.\n\n\
             If you did not request this, ignore this email.",
        ),
        TemplateKind::MfaSetupReminder => (
            "Set up two-factor authentication for {{tenant_name}}",
            r#"<!DOCTYPE html>
<html><body>
<h1>Secure Your Account</h1>
<p>Hi {{username}},</p>
<p>Your organization requires two-factor authentication for <strong>{{tenant_name}}</strong>.</p>
<p><a href="{{action_url}}">Set Up MFA Now</a></p>
<p>If you have already set up MFA, you can ignore this reminder.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             Your organization requires two-factor authentication \
             for {{tenant_name}}.\n\
             Set it up here: {{action_url}}\n\n\
             If you have already set up MFA, ignore this reminder.",
        ),
        // Notification-rule mail. The subject and body name the EVENT, because
        // that is the only thing the reader has: this goes to whatever addresses
        // an administrator typed into a rule — a SOC alias, an on-call list —
        // and "an event occurred, go look at the audit log" is a page they now
        // have to search.
        //
        // `event`, `action` and `outcome` come from `NotificationDispatcher`;
        // `username`, `tenant_name` and `org_name` are filled by the mail
        // consumer. The old body used only the second group and none of the
        // first, so a security alert said which tenant something happened in and
        // never what happened.
        //
        // `{{username}}` and `{{email}}` are the ACTOR's, not the recipient's —
        // a rule's recipients are addresses an administrator typed in and are
        // not users of the tenant at all. Naming the actor's address is the
        // pre-existing behaviour and worth keeping: an alert about a failed
        // login is not actionable without knowing whose account it was, and the
        // recipients are a tenant administrator's own choice of who may see it.
        //
        // `suppressed_count` and `window_note` are the rule's window (#551,
        // T-117): a rule mails one event type once per window and counts the
        // rest, so this mail says how many of the previous window's events were
        // not mailed — otherwise the one mail of a burst would read as one event.
        TemplateKind::AdminNotification => (
            "[{{org_name}}] {{event}} in {{tenant_name}}",
            r#"<!DOCTYPE html>
<html><body>
<h1>{{event}}</h1>
<p><strong>{{tenant_name}}</strong> ({{org_name}})</p>
<table>
  <tr><td>Event</td><td>{{event}}</td></tr>
  <tr><td>Request</td><td>{{action}}</td></tr>
  <tr><td>Outcome</td><td>{{outcome}}</td></tr>
  <tr><td>Actor</td><td>{{username}} ({{email}})</td></tr>
  <tr><td>Not mailed (previous window)</td><td>{{suppressed_count}}</td></tr>
</table>
<p>{{details}}</p>
<p>{{window_note}}</p>
<p>Review the tenant's audit log for the full record.</p>
</body></html>"#,
            "{{event}} — {{tenant_name}} ({{org_name}})\n\n\
             Event:   {{event}}\n\
             Request: {{action}}\n\
             Outcome: {{outcome}}\n\
             Actor:   {{username}} ({{email}})\n\
             Not mailed (previous window): {{suppressed_count}}\n\n\
             {{details}}\n\n\
             {{window_note}}\n\n\
             Review the tenant's audit log for the full record.",
        ),
        // D-09: deletion-cancel link email.
        TemplateKind::DeletionScheduled => (
            "Your {{tenant_name}} account deletion has been scheduled",
            r#"<!DOCTYPE html>
<html><body>
<h1>Account Deletion Scheduled</h1>
<p>Hi {{username}},</p>
<p>Your <strong>{{tenant_name}}</strong> account is scheduled for deletion
on <strong>{{expiry_time}}</strong>.</p>
<p>If you did not request this, <a href="{{action_url}}">click here to cancel</a>
before that date.</p>
<p>If you take no action, your account and all associated data will be permanently
deleted after the grace period.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             Your {{tenant_name}} account is scheduled for deletion on {{expiry_time}}.\n\n\
             To cancel, visit: {{action_url}}\n\n\
             If you take no action, your account and all associated data will be \
             permanently deleted after the grace period.",
        ),
        // D-12: export-ready link email (single-use download link).
        TemplateKind::ExportReady => (
            "Your {{tenant_name}} data export is ready",
            r#"<!DOCTYPE html>
<html><body>
<h1>Your Data Export is Ready</h1>
<p>Hi {{username}},</p>
<p>Your personal data export for <strong>{{tenant_name}}</strong> is ready.</p>
<p><a href="{{action_url}}">Download your data</a> — this link expires at
<strong>{{expiry_time}}</strong> and can only be used once.</p>
<p>If you did not request this export, please contact your administrator.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             Your personal data export for {{tenant_name}} is ready.\n\n\
             Download: {{action_url}}\n\
             Expires: {{expiry_time}}\n\
             This is a single-use link.\n\n\
             If you did not request this export, contact your administrator.",
        ),
        // G-7 / T23.7.2: a CIBA backchannel authentication request is waiting.
        // `client_name` and `binding_message` are the CLIENT's words (HTML-escaped
        // in the HTML body, like every value); `action_url` is the approval page
        // and the only way in. Nothing here is a credential: the page needs the
        // user signed in, so a forwarded mail approves nothing for anyone else.
        TemplateKind::CibaApproval => (
            "Approve a sign-in to {{tenant_name}}?",
            r#"<!DOCTYPE html>
<html><body>
<h1>Approve a sign-in?</h1>
<p>Hi {{username}},</p>
<p><strong>{{client_name}}</strong> asked to sign you in to <strong>{{tenant_name}}</strong>
from another device.</p>
<p>Message from the application: <strong>{{binding_message}}</strong></p>
<p><a href="{{action_url}}">Review and approve or refuse</a></p>
<p>This request expires at {{expiry_time}}.</p>
<p>If you did not expect this, do not approve it — open the link and refuse it, or
ignore this email and the request will expire.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             {{client_name}} asked to sign you in to {{tenant_name}} from another device.\n\n\
             Message from the application: {{binding_message}}\n\n\
             Review and approve or refuse: {{action_url}}\n\n\
             This request expires at {{expiry_time}}.\n\n\
             If you did not expect this, do not approve it — open the link and refuse it, \
             or ignore this email and the request will expire.",
        ),
        // O-7: the account's email address was changed. Sent to the address it
        // had BEFORE the change (the mail consumer's one SEC-055 exception
        // besides notification mail). `new_email`, `changed_at` and
        // `password_note` (empty, or one sentence with a leading space) come from
        // the publisher; `action_url` is the confirmation page of the "this wasn't
        // me" link, which locks the account only after an explicit POST, so a
        // scanner that pre-fetches the link changes nothing.
        TemplateKind::EmailChangeNotice => (
            "The email address of your {{tenant_name}} account was changed",
            r#"<!DOCTYPE html>
<html><body>
<h1>Your email address was changed</h1>
<p>Hi {{username}},</p>
<p>The email address of your <strong>{{tenant_name}}</strong> account was changed
to <strong>{{new_email}}</strong> at {{changed_at}}. This address will no longer
receive password resets for the account.{{password_note}}</p>
<p>If you made this change, you do not need to do anything.</p>
<p>If you did <strong>not</strong> make this change, someone else may have access
to your account. <a href="{{action_url}}">Lock my account and report it</a>: the
account is locked, signed out everywhere, put back on this address, and your
administrators are asked to review it.</p>
<p>The link works once and expires at {{expiry_time}}.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             The email address of your {{tenant_name}} account was changed to \
             {{new_email}} at {{changed_at}}. This address will no longer receive \
             password resets for the account.{{password_note}}\n\n\
             If you made this change, you do not need to do anything.\n\n\
             If you did NOT make this change, lock your account and report it:\n\
             {{action_url}}\n\n\
             The account is locked, signed out everywhere, put back on this address, \
             and your administrators are asked to review it. The link works once and \
             expires at {{expiry_time}}.",
        ),
        // U-2b: a provider identity was linked to the account. Sent to the
        // account's own address after every new link, so that a link its owner
        // did not make is noticed. No link to follow: the remedy is the
        // profile page, reached by signing in as usual.
        TemplateKind::FederationLinked => (
            "{{provider_name}} was linked to your {{tenant_name}} account",
            r#"<!DOCTYPE html>
<html><body>
<h1>A sign-in provider was linked to your account</h1>
<p>Hi {{username}},</p>
<p><strong>{{provider_name}}</strong> was linked to your <strong>{{tenant_name}}</strong>
account at {{linked_at}}. The {{provider_name}} account linked is
<strong>{{external_account}}</strong>. You can now sign in with it.</p>
<p>If you made this change, you do not need to do anything.</p>
<p>If you did <strong>not</strong>, sign in, remove it under <em>Profile &rarr; Linked
sign-in providers</em>, change your password, and tell your administrator.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             {{provider_name}} was linked to your {{tenant_name}} account at {{linked_at}}. \
             The {{provider_name}} account linked is {{external_account}}. \
             You can now sign in with it.\n\n\
             If you made this change, you do not need to do anything.\n\n\
             If you did NOT, sign in, remove it under Profile > Linked sign-in providers, \
             change your password, and tell your administrator.",
        ),
        // U-2b: an administrator invited the user to link a provider. The link
        // opens the profile page, which requires the user's own sign-in and
        // then their password before the provider flow starts; forwarding this
        // mail lets nobody else link anything.
        TemplateKind::FederationLinkInvitation => (
            "Link {{provider_name}} to your {{tenant_name}} account",
            r#"<!DOCTYPE html>
<html><body>
<h1>Link a sign-in provider</h1>
<p>Hi {{username}},</p>
<p>Your administrator invited you to link <strong>{{provider_name}}</strong> to your
<strong>{{tenant_name}}</strong> account, so you can sign in with it.</p>
<p><a href="{{action_url}}">Link {{provider_name}}</a>. You will be asked to sign in
and to confirm your password first.</p>
<p>The link works once and expires at {{expiry_time}}. If you were not expecting this,
ignore this email.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             Your administrator invited you to link {{provider_name}} to your \
             {{tenant_name}} account, so you can sign in with it.\n\n\
             Link it here (you will be asked to sign in and confirm your password first):\n\
             {{action_url}}\n\n\
             The link works once and expires at {{expiry_time}}. If you were not \
             expecting this, ignore this email.",
        ),
        // U-bundle review L3: the owner removed a provider link. Sent to the
        // account's own address, so an unlink its owner did not make is
        // noticed. No link to follow, as for the linked notice.
        TemplateKind::FederationUnlinked => (
            "{{provider_name}} was unlinked from your {{tenant_name}} account",
            r#"<!DOCTYPE html>
<html><body>
<h1>A sign-in provider was removed from your account</h1>
<p>Hi {{username}},</p>
<p><strong>{{provider_name}}</strong> was unlinked from your <strong>{{tenant_name}}</strong>
account at {{unlinked_at}}. You can no longer sign in with it.</p>
<p>If you made this change, you do not need to do anything.</p>
<p>If you did <strong>not</strong>, sign in, change your password, and tell your
administrator.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             {{provider_name}} was unlinked from your {{tenant_name}} account at \
             {{unlinked_at}}. You can no longer sign in with it.\n\n\
             If you made this change, you do not need to do anything.\n\n\
             If you did NOT, sign in, change your password, and tell your administrator.",
        ),
        // PWD-NOTICE: the password of an existing account was changed. No link
        // to follow, so that a copy of this mail teaches nobody to click one.
        TemplateKind::PasswordChanged => (
            "The password of your {{tenant_name}} account was changed",
            r#"<!DOCTYPE html>
<html><body>
<h1>Your password was changed</h1>
<p>Hi {{username}},</p>
<p>The password of your <strong>{{tenant_name}}</strong> account was changed at
{{changed_at}} {{changed_by}}.</p>
<p>Sign-in providers linked to the account: <strong>{{linked_providers}}</strong>.
Linked providers can still be used to sign in. Remove any you do not recognise under
<em>Profile &rarr; Linked sign-in providers</em>.</p>
<p>If you expected this change, you do not need to do anything.</p>
<p>If you did <strong>not</strong>, use <em>Forgot password</em> on the sign-in page to
set a new password, and tell your administrator.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             The password of your {{tenant_name}} account was changed at {{changed_at}} \
             {{changed_by}}.\n\n\
             Sign-in providers linked to the account: {{linked_providers}}. \
             Linked providers can still be used to sign in. Remove any you do not \
             recognise under Profile > Linked sign-in providers.\n\n\
             If you expected this change, you do not need to do anything.\n\n\
             If you did NOT, use \"Forgot password\" on the sign-in page to set a new \
             password, and tell your administrator.",
        ),
        // TA-30: a second factor was added or removed. Without a link, as the
        // password notice is.
        TemplateKind::SignInFactorChanged => (
            "The second factor of your {{tenant_name}} account was changed",
            r#"<!DOCTYPE html>
<html><body>
<h1>Your second factor was changed</h1>
<p>Hi {{username}},</p>
<p>On your <strong>{{tenant_name}}</strong> account, {{change}} at {{changed_at}}
{{changed_by}}.</p>
<p>If you expected this change, you do not need to do anything.</p>
<p>If you did <strong>not</strong>, change your password, remove any method you do not
recognise under <em>Profile &rarr; MFA Methods</em>, and tell your administrator. If you
can no longer sign in, your administrator can reset your second factor.</p>
</body></html>"#,
            "Hi {{username}},\n\n\
             On your {{tenant_name}} account, {{change}} at {{changed_at}} \
             {{changed_by}}.\n\n\
             If you expected this change, you do not need to do anything.\n\n\
             If you did NOT, change your password, remove any method you do not \
             recognise under Profile > MFA Methods, and tell your administrator. If \
             you can no longer sign in, your administrator can reset your second factor.",
        ),
    };

    EmailTemplate {
        id: Uuid::nil(),
        scope: SettingsScope::Org,
        scope_id: Uuid::nil(),
        kind,
        subject: subject.to_string(),
        html_body: html.to_string(),
        text_body: text.to_string(),
        created_at: now,
        updated_at: now,
    }
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn full_context() -> TemplateContext {
        HashMap::from([
            (PH_USERNAME.into(), "alice".into()),
            (PH_EMAIL.into(), "alice@example.com".into()),
            (PH_TENANT_NAME.into(), "Acme Corp".into()),
            (PH_ORG_NAME.into(), "Acme Org".into()),
            (PH_ACTION_URL.into(), "https://example.com/act".into()),
            (PH_EXPIRY_TIME.into(), "2026-03-20 12:00 UTC".into()),
        ])
    }

    // --- render ---

    #[test]
    fn render_replaces_all_placeholders() {
        let tpl = "Hello {{username}}, your email is {{email}}.";
        let ctx = full_context();
        let out = render(tpl, &ctx);
        assert_eq!(out, "Hello alice, your email is alice@example.com.");
    }

    #[test]
    fn render_leaves_unknown_placeholders() {
        let tpl = "Hello {{unknown_key}}!";
        let ctx = full_context();
        let out = render(tpl, &ctx);
        assert_eq!(out, "Hello {{unknown_key}}!");
    }

    #[test]
    fn render_empty_context_returns_template() {
        let tpl = "Hello {{username}}!";
        let ctx = TemplateContext::new();
        let out = render(tpl, &ctx);
        assert_eq!(out, "Hello {{username}}!");
    }

    #[test]
    fn render_no_placeholders_in_template() {
        let tpl = "No placeholders here.";
        let out = render(tpl, &full_context());
        assert_eq!(out, "No placeholders here.");
    }

    #[test]
    fn render_multiple_occurrences() {
        let tpl = "{{username}} and {{username}} again.";
        let out = render(tpl, &full_context());
        assert_eq!(out, "alice and alice again.");
    }

    #[test]
    fn render_resists_template_injection() {
        // A user-controlled value containing a placeholder must NOT be
        // expanded — single-pass rendering prevents this.
        let mut ctx = TemplateContext::new();
        ctx.insert("username".into(), "{{action_url}}".into());
        ctx.insert("action_url".into(), "https://evil.com".into());
        let tpl = "Hello {{username}}!";
        let out = render(tpl, &ctx);
        assert_eq!(
            out, "Hello {{action_url}}!",
            "injected placeholder must not expand"
        );
    }

    #[test]
    fn render_handles_unclosed_braces() {
        let tpl = "Hello {{ world";
        let out = render(tpl, &TemplateContext::new());
        assert_eq!(out, "Hello {{ world");
    }

    // --- resolve_template ---

    #[test]
    fn resolve_returns_tenant_when_present() {
        let org = builtin_template(TemplateKind::Activation);
        let mut tenant = org.clone();
        tenant.subject = "Tenant subject".into();
        let resolved = resolve_template(TemplateKind::Activation, Some(&org), Some(&tenant));
        assert_eq!(resolved.subject, "Tenant subject");
    }

    #[test]
    fn resolve_falls_back_to_org() {
        let mut org = builtin_template(TemplateKind::Activation);
        org.subject = "Org subject".into();
        let resolved = resolve_template(TemplateKind::Activation, Some(&org), None);
        assert_eq!(resolved.subject, "Org subject");
    }

    #[test]
    fn resolve_falls_back_to_builtin() {
        let resolved = resolve_template(TemplateKind::Activation, None, None);
        assert_eq!(resolved.id, Uuid::nil());
        assert!(resolved.subject.contains("{{tenant_name}}"));
    }

    // --- builtin_template ---

    #[test]
    fn all_builtins_have_non_empty_content() {
        for kind in TemplateKind::ALL {
            let t = builtin_template(*kind);
            assert!(!t.subject.is_empty(), "{kind} subject empty");
            assert!(!t.html_body.is_empty(), "{kind} html empty");
            assert!(!t.text_body.is_empty(), "{kind} text empty");
        }
    }

    #[test]
    fn builtin_activation_renders_with_context() {
        let t = builtin_template(TemplateKind::Activation);
        let ctx = full_context();
        let subject = render(&t.subject, &ctx);
        assert!(subject.contains("Acme Corp"));
        assert!(!subject.contains("{{"));
        let html = render(&t.html_body, &ctx);
        assert!(html.contains("alice"));
        assert!(html.contains("https://example.com/act"));
    }

    #[test]
    fn builtin_password_reset_renders_with_context() {
        let t = builtin_template(TemplateKind::PasswordReset);
        let ctx = full_context();
        let text = render(&t.text_body, &ctx);
        assert!(text.contains("alice"));
        assert!(text.contains("Acme Corp"));
        assert!(!text.contains("{{"));
    }

    #[test]
    fn builtin_mfa_renders_with_context() {
        let t = builtin_template(TemplateKind::MfaSetupReminder);
        let ctx = full_context();
        let html = render(&t.html_body, &ctx);
        assert!(html.contains("alice"));
        assert!(html.contains("Acme Corp"));
    }

    #[test]
    fn builtin_admin_renders_with_context() {
        let t = builtin_template(TemplateKind::AdminNotification);
        let ctx = full_context();
        let text = render(&t.text_body, &ctx);
        assert!(text.contains("Acme Org"));
        assert!(text.contains("alice@example.com"));
    }

    /// #551, T-117: the one mail of a window says how many events of the
    /// window before it were counted and not mailed, in both bodies.
    #[test]
    fn builtin_admin_renders_the_suppressed_count() {
        let t = builtin_template(TemplateKind::AdminNotification);
        let mut ctx = full_context();
        for (key, value) in [
            ("event", "login_failure"),
            ("action", "POST /api/v1/auth/login"),
            ("outcome", "Failure"),
            ("details", "POST /api/v1/auth/login (Failure)"),
            ("suppressed_count", "99"),
            (
                "window_note",
                "Not mailed in the previous window: 99 login_failure events.",
            ),
        ] {
            ctx.insert(key.into(), value.into());
        }
        let text = render(&t.text_body, &ctx);
        assert!(text.contains("Not mailed (previous window): 99"));
        assert!(text.contains("99 login_failure events"));
        assert!(!text.contains("{{"));
        let html = render_html(&t.html_body, &ctx);
        assert!(html.contains("<td>Not mailed (previous window)</td><td>99</td>"));
        assert!(html.contains("99 login_failure events"));
        assert!(!html.contains("{{"));
    }

    #[test]
    fn builtin_ciba_approval_names_the_client_message_and_link_and_escapes_them() {
        let t = builtin_template(TemplateKind::CibaApproval);
        let mut ctx = full_context();
        ctx.insert("client_name".into(), "Call <b>Centre</b>".into());
        ctx.insert("binding_message".into(), "Pay J.Doe & co".into());
        ctx.insert(
            PH_ACTION_URL.into(),
            "https://id.example/ciba/approve?request_id=abc".into(),
        );

        let text = render(&t.text_body, &ctx);
        assert!(text.contains("Call <b>Centre</b>"));
        assert!(text.contains("Pay J.Doe & co"));
        assert!(text.contains("https://id.example/ciba/approve?request_id=abc"));
        assert!(!text.contains("{{"));

        // The client chose both words: in the HTML body they are text, not markup.
        let html = render_html(&t.html_body, &ctx);
        assert!(html.contains("Call &lt;b&gt;Centre&lt;/b&gt;"));
        assert!(html.contains("Pay J.Doe &amp; co"));
        assert!(!html.contains("<b>Centre"));
        assert!(!html.contains("{{"));

        // The subject carries neither the client's name nor its message.
        let subject = render(&t.subject, &ctx);
        assert!(!subject.contains("Centre") && !subject.contains("J.Doe"));
        assert!(!subject.contains("{{"));
    }

    #[test]
    fn builtin_email_change_notice_names_the_new_address_and_the_lock_link() {
        let t = builtin_template(TemplateKind::EmailChangeNotice);
        let mut ctx = full_context();
        ctx.insert("new_email".into(), "<new>@example.test".into());
        ctx.insert("changed_at".into(), "2026-12-18T10:00:00Z".into());
        ctx.insert("password_note".into(), String::new());
        ctx.insert(
            PH_ACTION_URL.into(),
            "https://id.example/auth/email-change-report?change_id=c&token=t".into(),
        );

        let text = render(&t.text_body, &ctx);
        assert!(text.contains("<new>@example.test"));
        assert!(text.contains("https://id.example/auth/email-change-report?change_id=c&token=t"));
        assert!(!text.contains("{{"));

        let html = render_html(&t.html_body, &ctx);
        assert!(html.contains("&lt;new&gt;@example.test"));
        assert!(!html.contains("{{"));
        assert!(!render(&t.subject, &ctx).contains("{{"));
        // Without a password change the paragraph ends as it always did.
        assert!(text.contains("password resets for the account.\n\nIf you made"));
        assert!(html.contains("receive password resets for the account.</p>"));

        ctx.insert("password_note".into(), " It changed too.".into());
        let text = render(&t.text_body, &ctx);
        assert!(text.contains("for the account. It changed too.\n\nIf you made"));
        assert!(render_html(&t.html_body, &ctx).contains("the account. It changed too.</p>"));
    }

    #[test]
    fn builtin_federation_link_mails_render_every_placeholder() {
        let linked = builtin_template(TemplateKind::FederationLinked);
        let mut ctx = full_context();
        ctx.insert("provider_name".into(), "<Okta>".into());
        ctx.insert("linked_at".into(), "2026-12-19T10:00:00Z".into());
        ctx.insert("external_account".into(), "ada@okta.example".into());
        let text = render(&linked.text_body, &ctx);
        assert!(text.contains("<Okta>") && !text.contains("{{"));
        assert!(
            text.contains("ada@okta.example"),
            "names the account linked"
        );
        let html = render_html(&linked.html_body, &ctx);
        assert!(html.contains("&lt;Okta&gt;") && !html.contains("{{"));
        assert!(!render(&linked.subject, &ctx).contains("{{"));

        let invite = builtin_template(TemplateKind::FederationLinkInvitation);
        ctx.insert(
            PH_ACTION_URL.into(),
            "https://id.example/profile?link_provider=p#link_invitation=t".into(),
        );
        let text = render(&invite.text_body, &ctx);
        assert!(text.contains("https://id.example/profile?link_provider=p#link_invitation=t"));
        assert!(!text.contains("{{"));
        assert!(!render_html(&invite.html_body, &ctx).contains("{{"));
        assert!(!render(&invite.subject, &ctx).contains("{{"));

        let unlinked = builtin_template(TemplateKind::FederationUnlinked);
        ctx.insert("unlinked_at".into(), "2026-12-19T11:00:00Z".into());
        let text = render(&unlinked.text_body, &ctx);
        assert!(text.contains("<Okta>") && !text.contains("{{"));
        assert!(!render_html(&unlinked.html_body, &ctx).contains("{{"));
        assert!(!render(&unlinked.subject, &ctx).contains("{{"));
    }

    #[test]
    fn builtin_password_changed_says_when_how_and_which_providers() {
        let t = builtin_template(TemplateKind::PasswordChanged);
        let mut ctx = full_context();
        ctx.insert("changed_at".into(), "2026-12-26 10:00:00 UTC".into());
        ctx.insert(
            "changed_by".into(),
            "by the account's owner, while signed in".into(),
        );
        ctx.insert("linked_providers".into(), "GitHub, <b>Okta</b>".into());

        let text = render(&t.text_body, &ctx);
        assert!(text.contains(
            "was changed at 2026-12-26 10:00:00 UTC by the account's owner, while signed in."
        ));
        assert!(text.contains("linked to the account: GitHub, <b>Okta</b>."));
        assert!(text.contains("Forgot password") && text.contains("administrator"));
        // The name is an operator's text: in the HTML body it is not markup.
        let html = render_html(&t.html_body, &ctx);
        assert!(html.contains("GitHub, &lt;b&gt;Okta&lt;/b&gt;"));
        for part in [text, html, render(&t.subject, &ctx)] {
            assert!(!part.contains("{{"), "{part}");
            assert!(!part.contains("https://example.com/act"), "no link");
        }

        // A tenant's own template takes the place of the built-in one.
        let mut own = t.clone();
        own.scope = SettingsScope::Tenant;
        own.subject = "Passwort: {{changed_at}}".into();
        let used = resolve_template(TemplateKind::PasswordChanged, None, Some(&own));
        let mail = render_email(&used, "alice@example.com", &ctx);
        assert_eq!(mail.subject, "Passwort: 2026-12-26 10:00:00 UTC");
    }

    /// TA-30: what was changed, when and by whom; no link and no placeholder.
    #[test]
    fn builtin_sign_in_factor_changed_says_what_when_and_by_whom() {
        let t = builtin_template(TemplateKind::SignInFactorChanged);
        let mut ctx = full_context();
        ctx.insert(
            "change".into(),
            "a passkey or security key was added".into(),
        );
        ctx.insert("changed_at".into(), "2027-01-01 10:00:00 UTC".into());
        ctx.insert("changed_by".into(), "by an administrator".into());
        let text = render(&t.text_body, &ctx);
        assert!(text.contains(
            "a passkey or security key was added at 2027-01-01 10:00:00 UTC by an administrator."
        ));
        for part in [
            text,
            render_html(&t.html_body, &ctx),
            render(&t.subject, &ctx),
        ] {
            assert!(!part.contains("{{"), "{part}");
            assert!(!part.contains("https://example.com/act"), "no link");
        }
    }

    // --- render_html / escape_html ---

    #[test]
    fn render_html_escapes_angle_brackets() {
        let mut ctx = TemplateContext::new();
        ctx.insert("username".into(), "<script>alert(1)</script>".into());
        let out = render_html("Hello {{username}}!", &ctx);
        assert_eq!(out, "Hello &lt;script&gt;alert(1)&lt;/script&gt;!");
        // Ensure the raw tag is NOT present.
        assert!(!out.contains("<script>"));
    }

    #[test]
    fn render_html_escapes_ampersand_and_quotes() {
        let mut ctx = TemplateContext::new();
        ctx.insert("val".into(), "a&b \"c\" 'd'".into());
        let out = render_html("{{val}}", &ctx);
        assert_eq!(out, "a&amp;b &quot;c&quot; &#x27;d&#x27;");
    }

    #[test]
    fn render_plain_does_not_escape() {
        let mut ctx = TemplateContext::new();
        ctx.insert("username".into(), "<b>alice</b>".into());
        let out = render("Hello {{username}}", &ctx);
        assert_eq!(out, "Hello <b>alice</b>");
    }

    // --- render_email ---

    #[test]
    fn render_email_produces_correct_message() {
        let t = builtin_template(TemplateKind::Activation);
        let ctx = full_context();
        let msg = render_email(&t, "user@test.com", &ctx);
        assert_eq!(msg.to, "user@test.com");
        assert!(msg.subject.contains("Acme Corp"));
        assert!(msg.html_body.unwrap().contains("alice"));
        assert!(msg.text_body.unwrap().contains("alice"));
    }

    #[test]
    fn render_email_strips_crlf_from_subject() {
        let t = builtin_template(TemplateKind::Activation);
        let mut ctx = full_context();
        // Inject CR/LF into a user-controlled value that appears in the subject.
        ctx.insert(
            PH_TENANT_NAME.into(),
            "Evil\r\nBcc: victim@example.com".into(),
        );
        let msg = render_email(&t, "user@test.com", &ctx);
        assert!(!msg.subject.contains('\r'), "subject must not contain CR");
        assert!(!msg.subject.contains('\n'), "subject must not contain LF");
        assert!(
            msg.subject.contains("EvilBcc: victim@example.com"),
            "non-control characters should be preserved"
        );
    }

    #[test]
    fn render_email_html_body_is_escaped() {
        let t = builtin_template(TemplateKind::Activation);
        let mut ctx = full_context();
        ctx.insert(PH_USERNAME.into(), "<img src=x onerror=alert(1)>".into());
        let msg = render_email(&t, "victim@test.com", &ctx);
        let html = msg.html_body.unwrap();
        // HTML body must not contain unescaped injection.
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;img"));
        // Text body must NOT be escaped — plain text is safe.
        let text = msg.text_body.unwrap();
        assert!(text.contains("<img src=x onerror=alert(1)>"));
    }
}
