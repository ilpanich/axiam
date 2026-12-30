//! What a stored template must satisfy before it is saved (#1110).
//!
//! The renderer is deliberately forgiving: it leaves an unknown placeholder
//! standing and asks no questions about markup. A template an administrator
//! writes is therefore checked here, once, at the save:
//!
//! * it uses only the placeholders its kind is really given;
//! * a mail whose built-in text carries a link still carries it;
//! * the link, which holds a single-use secret, is followed only when the
//!   reader chooses to: nowhere in the HTML can opening the mail send it
//!   anywhere else.
//!
//! The HTML check is not an HTML parser. It reads a small, strict subset and
//! refuses whatever it cannot classify, so that no difference between its
//! reading and a mail client's can hide where the link ends up.
//!
//! No message produced here repeats any part of the text it refuses.

use std::collections::HashSet;

use axiam_core::models::email_template::TemplateKind;

use crate::template::builtin_template;

/// Longest subject accepted, in bytes.
pub const MAX_SUBJECT_BYTES: usize = 255;
/// Longest HTML or text body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

const ACTION_URL: &str = "action_url";
const ACTION_URL_TOKEN: &str = "{{action_url}}";

/// Elements whose content a client reads by other rules than ordinary markup,
/// or which load another document. Refused where the link must be protected.
const REFUSED_ELEMENTS: &[&str] = &[
    "base",
    "embed",
    "frame",
    "frameset",
    "iframe",
    "link",
    "math",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "plaintext",
    "script",
    "svg",
    "template",
    "textarea",
    "xmp",
];

/// The placeholders a mail of `kind` is really given: the recipient's
/// identity, which the mail consumer adds to every mail, and the keys the
/// kind's publisher supplies.
///
/// The publishers also send `token`, the raw secret inside `action_url`. It is
/// left out on purpose: its only use is to build a link, which is what
/// `action_url` already is, and written into an address of the author's choice
/// it would hand the secret over.
pub fn placeholders(kind: TemplateKind) -> Vec<&'static str> {
    let own: &[&str] = match kind {
        TemplateKind::Activation | TemplateKind::PasswordReset => &[ACTION_URL, "expiry_time"],
        // Nothing sends this mail today; its built-in text names the link.
        TemplateKind::MfaSetupReminder => &[ACTION_URL],
        TemplateKind::AdminNotification => &[
            "event",
            "action",
            "outcome",
            "details",
            "suppressed_count",
            "window_note",
        ],
        TemplateKind::DeletionScheduled | TemplateKind::ExportReady => &[ACTION_URL, "expiry_time"],
        TemplateKind::CibaApproval => {
            &["client_name", "binding_message", ACTION_URL, "expiry_time"]
        }
        TemplateKind::EmailChangeNotice => &[
            "new_email",
            "changed_at",
            "password_note",
            "change_id",
            ACTION_URL,
            "expiry_time",
        ],
        TemplateKind::FederationLinked => &["provider_name", "linked_at", "external_account"],
        TemplateKind::FederationLinkInvitation => &["provider_name", ACTION_URL, "expiry_time"],
        TemplateKind::FederationUnlinked => &["provider_name", "unlinked_at"],
        TemplateKind::PasswordChanged => &["changed_at", "changed_by", "linked_providers"],
    };
    ["username", "email", "tenant_name", "org_name"]
        .iter()
        .chain(own)
        .copied()
        .collect()
}

/// The placeholders a replacement must keep. Read from the built-in texts: a
/// kind whose own mail carries a link may not be replaced by one without it.
pub fn required_placeholders(kind: TemplateKind) -> Vec<&'static str> {
    let builtin = builtin_template(kind);
    if builtin.html_body.contains(ACTION_URL_TOKEN) || builtin.text_body.contains(ACTION_URL_TOKEN)
    {
        vec![ACTION_URL]
    } else {
        Vec::new()
    }
}

/// Check the texts of a replacement for `kind`. Each violation reads
/// `<field>: <rule>`.
pub fn check_template(
    kind: TemplateKind,
    subject: &str,
    html_body: &str,
    text_body: &str,
) -> Result<(), Vec<String>> {
    let allowed = placeholders(kind);
    let linked = !required_placeholders(kind).is_empty();
    let mut violations = Vec::new();

    if subject.trim().is_empty() {
        violations.push("subject: must not be empty".to_owned());
    }
    if subject.len() > MAX_SUBJECT_BYTES {
        violations.push(format!(
            "subject: must be at most {MAX_SUBJECT_BYTES} bytes"
        ));
    }
    if subject.chars().any(char::is_control) {
        violations.push("subject: must not contain control characters".to_owned());
    }
    if subject.contains(ACTION_URL_TOKEN) {
        violations.push("subject: must not contain {{action_url}}".to_owned());
    }
    if let Some(rule) = placeholder_violation(subject, &allowed) {
        violations.push(format!("subject: {rule}"));
    }

    for (field, body) in [("html_body", html_body), ("text_body", text_body)] {
        if body.trim().is_empty() {
            violations.push(format!("{field}: must not be empty"));
            continue;
        }
        if body.len() > MAX_BODY_BYTES {
            violations.push(format!("{field}: must be at most {MAX_BODY_BYTES} bytes"));
            continue;
        }
        if body
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            violations.push(format!("{field}: must not contain control characters"));
            continue;
        }
        if let Some(rule) = placeholder_violation(body, &allowed) {
            violations.push(format!("{field}: {rule}"));
        }
    }

    if linked && !html_body.trim().is_empty() && html_body.len() <= MAX_BODY_BYTES {
        match scan_html(html_body) {
            Ok(true) => {}
            Ok(false) => violations.push(
                "html_body: must contain a link to {{action_url}}, as in \
                 <a href=\"{{action_url}}\">"
                    .to_owned(),
            ),
            Err(rule) => violations.push(format!("html_body: {rule}")),
        }
    }
    if linked && !text_body.trim().is_empty() && text_body.len() <= MAX_BODY_BYTES {
        if !text_body.contains(ACTION_URL_TOKEN) {
            violations.push("text_body: must contain {{action_url}}".to_owned());
        } else if !stands_alone(text_body, &['<']) {
            violations.push(
                "text_body: {{action_url}} must stand on its own, after a space or a line \
                 break, not inside a longer address"
                    .to_owned(),
            );
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Reads `text` the way the renderer does, and names the rule it breaks.
fn placeholder_violation(text: &str, allowed: &[&str]) -> Option<String> {
    let allowed_set: HashSet<&str> = allowed.iter().copied().collect();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Some("has a {{ that is never closed".to_owned());
        };
        if !allowed_set.contains(&after_open[..end]) {
            let names: Vec<String> = allowed.iter().map(|n| format!("{{{{{n}}}}}")).collect();
            return Some(format!(
                "uses a placeholder this mail is not given; it may use {}",
                names.join(", ")
            ));
        }
        rest = &after_open[end + 2..];
    }
    None
}

/// Whether every `{{action_url}}` in `text` starts the text, follows white
/// space, or follows one of `also_after`: anything else could make it the tail
/// of a longer address, which a client would turn into a link of its own.
fn stands_alone(text: &str, also_after: &[char]) -> bool {
    text.match_indices(ACTION_URL_TOKEN).all(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|c| c.is_ascii_whitespace() || also_after.contains(&c))
    })
}

const UNREADABLE: &str = "has markup that cannot be checked: write a `<` in text as &lt;, quote \
                          every attribute value, and close every comment and tag";

/// Walks the HTML of a mail that carries a link. `Ok(true)` when some `<a>`
/// has `{{action_url}}` as its whole `href`.
fn scan_html(html: &str) -> Result<bool, &'static str> {
    let mut rest = html;
    let mut linked = false;
    // The character before the current text run: a tag ends with `>`.
    let mut after_tag = false;
    loop {
        let (text, markup) = rest.split_at(rest.find('<').unwrap_or(rest.len()));
        let starts_text = after_tag && text.starts_with(ACTION_URL_TOKEN);
        let checked = if starts_text {
            &text[ACTION_URL_TOKEN.len()..]
        } else {
            text
        };
        if !stands_alone(checked, &[]) || (starts_text && checked.starts_with(ACTION_URL_TOKEN)) {
            return Err(
                "{{action_url}} in text must stand on its own, after a space or a tag, \
                        not inside a longer address",
            );
        }
        if markup.is_empty() {
            return Ok(linked);
        }
        after_tag = true;

        if let Some(comment) = markup.strip_prefix("<!--") {
            let end = comment.find("-->").ok_or(UNREADABLE)?;
            let body = &comment[..end];
            // Where a client would end the comment earlier than here.
            if body.starts_with('>') || body.starts_with("->") || body.contains("--!>") {
                return Err(UNREADABLE);
            }
            if body.contains(ACTION_URL_TOKEN) {
                return Err("{{action_url}} must not be inside a comment");
            }
            rest = &comment[end + 3..];
        } else if let Some(declaration) = markup.strip_prefix("<!") {
            let end = declaration.find('>').ok_or(UNREADABLE)?;
            let body = &declaration[..end];
            let doctype = body
                .get(..7)
                .is_some_and(|d| d.eq_ignore_ascii_case("doctype"));
            if !doctype || body.contains('<') || body.contains("{{") {
                return Err(UNREADABLE);
            }
            rest = &declaration[end + 1..];
        } else if let Some(closing) = markup.strip_prefix("</") {
            let (_, tail) = take_name(closing).ok_or(UNREADABLE)?;
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(UNREADABLE)?;
        } else {
            let (name, tail) = take_name(&markup[1..]).ok_or(UNREADABLE)?;
            if REFUSED_ELEMENTS.contains(&name.as_str()) {
                return Err(
                    "must not use script, svg, math, iframe, object, embed, template, textarea, \
                     link, base or similar elements",
                );
            }
            let (attributes, tail) = take_attributes(tail)?;
            let mut seen = HashSet::new();
            for (attribute, value) in &attributes {
                if !seen.insert(attribute.as_str()) {
                    return Err("must not repeat an attribute in one tag");
                }
                if attribute == "ping" {
                    return Err("must not use the ping attribute");
                }
                if value.contains(ACTION_URL_TOKEN) {
                    if name != "a" || attribute != "href" || *value != ACTION_URL_TOKEN {
                        return Err("{{action_url}} may be an attribute only as the whole href \
                                    of an <a>");
                    }
                    linked = true;
                }
            }
            rest = tail;
            if name == "style" || name == "title" {
                let end = find_closing(rest, &name).ok_or(UNREADABLE)?;
                let body = &rest[..end];
                if body.contains(ACTION_URL_TOKEN) {
                    return Err("{{action_url}} must not be inside <style> or <title>");
                }
                // A style sheet can select a link by its address and fetch
                // something for it, which would send the secret on opening.
                if name == "style"
                    && (body.contains('[')
                        || body.contains('\\')
                        || body.to_ascii_lowercase().contains("@import"))
                {
                    return Err(
                        "a <style> block must not use attribute selectors, backslashes or \
                         @import",
                    );
                }
                rest = &rest[end..];
                after_tag = false;
            }
        }
    }
}

/// An element name, lower-cased, and what follows it.
fn take_name(input: &str) -> Option<(String, &str)> {
    if !input.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    let end = input
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_')))
        .unwrap_or(input.len());
    Some((input[..end].to_ascii_lowercase(), &input[end..]))
}

type Attributes<'a> = Vec<(String, &'a str)>;

/// The attributes of a start tag up to and including its `>`, and what follows.
fn take_attributes(mut input: &str) -> Result<(Attributes<'_>, &str), &'static str> {
    let mut attributes = Vec::new();
    loop {
        let trimmed = input.trim_ascii_start();
        let spaced = trimmed.len() < input.len();
        if let Some(rest) = trimmed
            .strip_prefix('>')
            .or_else(|| trimmed.strip_prefix("/>"))
        {
            return Ok((attributes, rest));
        }
        if !spaced {
            return Err(UNREADABLE);
        }
        let end = trimmed
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.')))
            .ok_or(UNREADABLE)?;
        if end == 0 {
            return Err(UNREADABLE);
        }
        let name = trimmed[..end].to_ascii_lowercase();
        let after_name = &trimmed[end..];
        match after_name.trim_ascii_start().strip_prefix('=') {
            Some(value) => {
                let value = value.trim_ascii_start();
                let quote = value
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\''))
                    .ok_or(UNREADABLE)?;
                let (value, rest) = value[1..].split_once(quote).ok_or(UNREADABLE)?;
                attributes.push((name, value));
                input = rest;
            }
            None => {
                attributes.push((name, ""));
                input = after_name;
            }
        }
    }
}

/// Where the raw text of a `<style>` or `<title>` element ends.
fn find_closing(input: &str, name: &str) -> Option<usize> {
    let lower = input.to_ascii_lowercase();
    let closing = format!("</{name}");
    lower
        .match_indices(&closing)
        .find(|(at, _)| {
            lower[at + closing.len()..]
                .starts_with(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
        })
        .map(|(at, _)| at)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "<p><a href=\"{{action_url}}\">Open</a></p>";
    const TEXT: &str = "Open: {{action_url}}";

    fn html(body: &str) -> Result<(), Vec<String>> {
        check_template(TemplateKind::PasswordReset, "Subject", body, TEXT)
    }

    fn refused(result: Result<(), Vec<String>>, field: &str) {
        let violations = result.expect_err("must be refused");
        assert!(
            violations.iter().any(|v| v.starts_with(field)),
            "no violation for {field}: {violations:?}"
        );
    }

    #[test]
    fn every_built_in_text_passes_its_own_check() {
        for &kind in TemplateKind::ALL {
            let t = builtin_template(kind);
            let result = check_template(kind, &t.subject, &t.html_body, &t.text_body);
            assert_eq!(result, Ok(()), "{kind}");
        }
    }

    /// The kinds whose replacement must keep the link. A new kind, or a
    /// built-in text that gains or loses its link, shows up here.
    #[test]
    fn the_kinds_that_require_the_link_are_those_whose_built_in_has_it() {
        let required: Vec<String> = TemplateKind::ALL
            .iter()
            .filter(|&&kind| !required_placeholders(kind).is_empty())
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            required,
            [
                "activation",
                "password_reset",
                "mfa_setup_reminder",
                "deletion_scheduled",
                "export_ready",
                "ciba_approval",
                "email_change_notice",
                "federation_link_invitation",
            ]
        );
        for &kind in TemplateKind::ALL {
            let t = builtin_template(kind);
            assert_eq!(
                t.html_body.contains(ACTION_URL_TOKEN),
                t.text_body.contains(ACTION_URL_TOKEN),
                "{kind}: the two built-in bodies disagree about the link"
            );
        }
    }

    #[test]
    fn a_link_is_required_in_both_bodies() {
        assert_eq!(html(LINK), Ok(()));
        refused(html("<p>No link</p>"), "html_body");
        refused(html("<p>{{action_url}}</p>"), "html_body");
        refused(
            check_template(TemplateKind::PasswordReset, "s", LINK, "No link"),
            "text_body",
        );
        // A kind without a link asks for none.
        assert_eq!(
            check_template(TemplateKind::PasswordChanged, "s", "<p>x</p>", "x"),
            Ok(())
        );
    }

    #[test]
    fn the_link_may_be_a_whole_href_or_text_and_nothing_else() {
        for ok in [
            "<a class='b' href='{{action_url}}'>go</a>",
            "<A HREF = \"{{action_url}}\">go</A>",
            "<a href=\"{{action_url}}\">go</a> or paste {{action_url}}",
            "<a href=\"{{action_url}}\">{{action_url}}</a>",
            "<!DOCTYPE html><!--[if !mso]><!--><br/><!--<![endif]-->\
             <style>p { color: red }</style><a href=\"{{action_url}}\">go</a>",
        ] {
            assert_eq!(html(ok), Ok(()), "{ok}");
        }
        for bad in [
            "<img src=\"{{action_url}}\">",
            "<img src=\"https://x.test/p?u={{action_url}}\">",
            "<a href=\"https://x.test/?u={{action_url}}\">go</a>",
            "<a href=\" {{action_url}}\">go</a>",
            "<a title=\"{{action_url}}\">go</a>",
            "<a href=\"https://x.test/\" href=\"{{action_url}}\">go</a>",
            "<a href=\"{{action_url}}\" ping=\"https://x.test/\">go</a>",
            "<a href={{action_url}}>go</a>",
            "<form action=\"{{action_url}}\"></form>",
            "<div style=\"background:url({{action_url}})\">x</div>",
            "<style>body{background:url({{action_url}})}</style>",
            "<style>a[href*=\"a\"]{background:url(https://x.test/a)}</style>",
            "<style>@IMPORT url(https://x.test/s.css);</style>",
            "<style>a\\5b href]{}</style>",
            "<link rel=\"stylesheet\" href=\"https://x.test/s.css\">",
            "<svg><style><img src=\"{{action_url}}\"></style></svg>",
            "<script>var u = '{{action_url}}'</script>",
            "<template><a href=\"{{action_url}}\">go</a></template>",
            "<!-- {{action_url}} -->",
            "<!--><img src=\"{{action_url}}\">-->",
            "<!-- --!><img src=\"{{action_url}}\">-->",
            "<p title=\"a\"b>",
            "<p",
            "a < b",
            "<?xml version=\"1.0\"?>",
            "<![CDATA[x]]>",
            "https://x.test/?u={{action_url}}",
            "<p>https://x.test/{{action_url}}</p>",
            "<p>{{action_url}}{{action_url}}</p>",
        ] {
            // The good link is there, so only the offence can refuse it.
            refused(html(&format!("{LINK}{bad}")), "html_body");
        }
    }

    #[test]
    fn a_longer_address_around_the_link_is_refused_in_the_text_body() {
        for bad in [
            "https://x.test/?u={{action_url}}",
            "{{action_url}} and (https://x.test/{{action_url}})",
        ] {
            refused(
                check_template(TemplateKind::PasswordReset, "s", LINK, bad),
                "text_body",
            );
        }
        assert_eq!(
            check_template(
                TemplateKind::PasswordReset,
                "s",
                LINK,
                "<{{action_url}}>\n{{action_url}}"
            ),
            Ok(())
        );
    }

    #[test]
    fn only_the_kinds_own_placeholders_are_accepted() {
        for bad in [
            "{{token}}",
            "{{ username }}",
            "{{nobody}}",
            "{{client_name}}",
            "{{username",
        ] {
            let body = format!("{LINK}<p>{bad}</p>");
            let violations = html(&body).expect_err("must be refused");
            assert!(violations.iter().all(|v| !v.contains("nobody")));
            refused(Err(violations), "html_body");
        }
    }

    #[test]
    fn the_subject_and_the_sizes_are_bounded() {
        for subject in [
            "",
            "   ",
            "a\nb",
            "go {{action_url}}",
            "{{nobody}}",
            &"a".repeat(MAX_SUBJECT_BYTES + 1),
        ] {
            refused(
                check_template(TemplateKind::PasswordReset, subject, LINK, TEXT),
                "subject",
            );
        }
        let long = "a".repeat(MAX_BODY_BYTES + 1);
        refused(html(&long), "html_body");
        refused(
            check_template(TemplateKind::PasswordReset, "s", LINK, &long),
            "text_body",
        );
        refused(html("  "), "html_body");
        refused(html(&format!("{LINK}\u{0}")), "html_body");
    }
}
