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
//!   anywhere else. Such a mail also carries no event handler and no link of
//!   another scheme than `https`, `http` or `mailto`.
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
/// which load another document, or which send what they hold to a server of the
/// author's choice. Refused where the link must be protected.
const REFUSED_ELEMENTS: &[&str] = &[
    "base",
    "button",
    "datalist",
    "embed",
    "form",
    "frame",
    "frameset",
    "iframe",
    "input",
    "isindex",
    "keygen",
    "link",
    "math",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "optgroup",
    "option",
    "plaintext",
    "script",
    "select",
    "svg",
    "template",
    "textarea",
    "xmp",
];

/// Elements that separate the text before them from the text after them in every
/// client. Any other tag, like a comment, may leave the two joined.
const BLOCK_ELEMENTS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "body",
    "br",
    "caption",
    "center",
    "dd",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "ul",
];

/// The schemes a link written in the template may use.
const LINK_SCHEMES: &[&str] = &["https", "http", "mailto"];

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
        TemplateKind::SignInFactorChanged => &["change", "changed_at", "changed_by"],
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
        } else if !stands_alone(text_body, true) {
            violations.push(
                "text_body: {{action_url}} must stand on its own, with a space or a line break \
                 before and after it, not inside a longer address"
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

/// Whether every `{{action_url}}` in `text` has white space or an end of the
/// text on both sides, or a `<` after it: anything else could join it to a
/// longer address, which a client would turn into a link of its own. With
/// `angle`, `<{{action_url}}>` and a `<` before it are accepted too.
fn stands_alone(text: &str, angle: bool) -> bool {
    text.match_indices(ACTION_URL_TOKEN).all(|(at, token)| {
        let before = text[..at].chars().next_back();
        let after = text[at + token.len()..].chars().next();
        let opened = angle && before == Some('<');
        (opened || before.is_none_or(|c| c.is_ascii_whitespace()))
            && after.is_none_or(|c| c.is_ascii_whitespace() || c == '<' || (opened && c == '>'))
    })
}

/// Whether `css` can load something, or cannot be told not to: what it loads may
/// depend on what the mail shows (a font per character), and so on the link.
///
/// Escapes are refused outright, and so are placeholders, whose values are not
/// checked. A comment may split a word for one client and not for another, so
/// the text is read with its comments and without them.
fn css_loads(css: &str) -> bool {
    if css.contains('\\') || css.contains("{{") {
        return true;
    }
    let css: String = css
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let mut bare = String::with_capacity(css.len());
    let mut rest = css.as_str();
    while let Some((before, comment)) = rest.split_once("/*") {
        bare.push_str(before);
        rest = comment.split_once("*/").map_or("", |(_, after)| after);
    }
    bare.push_str(rest);
    [
        "@font-face",
        "@import",
        "url(",
        "image-set(",
        "src(",
        "src:",
    ]
    .iter()
    .any(|loads| css.contains(loads) || bare.contains(loads))
}

/// [`css_loads`] for a `style` attribute, where a character may also be written
/// as a character reference. Only the quotes and `&amp;` are accepted as such.
fn style_attribute_loads(value: &str) -> bool {
    css_loads(value)
        || value.match_indices('&').any(|(at, _)| {
            !["&quot;", "&apos;", "&#34;", "&#39;", "&amp;"]
                .iter()
                .any(|known| value[at..].starts_with(known))
        })
}

/// The markup inside a conditional comment (`<!--[if mso]>…<![endif]-->`), which
/// Outlook reads although it stands in a comment. `Ok(None)` for an ordinary
/// comment, and for the one that opens a part for every other client
/// (`<!--[if !mso]><!-->`), which holds no markup.
fn conditional_markup(comment: &str) -> Result<Option<&str>, &'static str> {
    const RULE: &str = "has a conditional comment that cannot be checked: write \
                        <!--[if mso]>…<![endif]-->, with every tag inside it closed by its >";
    let condensed: String = comment
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if !condensed.starts_with("[if") && !condensed.contains("<![if") {
        return Ok(None);
    }
    let (condition, content) = comment
        .strip_prefix('[')
        .and_then(|c| c.split_once("]>"))
        .ok_or(RULE)?;
    if !condition
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '(' | ')' | '!' | '&' | '|' | '.'))
    {
        return Err(RULE);
    }
    if matches!(content.trim_ascii(), "<!" | "<!--") {
        return Ok(None);
    }
    const END: &str = "<![endif]";
    content
        .len()
        .checked_sub(END.len())
        .filter(|&at| content.is_char_boundary(at) && content[at..].eq_ignore_ascii_case(END))
        .map(|at| Some(&content[..at]))
        .ok_or(RULE)
}

const UNREADABLE: &str = "has markup that cannot be checked: write a `<` in text as &lt;, quote \
                          every attribute value, and close every comment and tag";

const STYLE_RULE: &str = "a <style> block or style attribute must not load anything (url(), \
                          image-set(), src, @font-face, @import), nor use a placeholder, a \
                          backslash or, in a block, an attribute selector; in an attribute only \
                          quotes and & may be written as character references";

/// Whether the `href` as written has an allowed scheme, or none.
///
/// Nothing is decoded: a character reference where the scheme would be is
/// refused, as is a placeholder there, whose value could name any scheme. A
/// control character or blank inside the scheme makes it none of the allowed.
fn has_allowed_scheme(href: &str) -> bool {
    let href = href.trim_ascii();
    let end = href.find([':', '/', '?', '#', '&']).unwrap_or(href.len());
    let (head, tail) = href.split_at(end);
    match tail.chars().next() {
        Some(':') => LINK_SCHEMES.iter().any(|s| head.eq_ignore_ascii_case(s)),
        Some('&') => false,
        _ => !head.contains("{{"),
    }
}

/// Checks the HTML of a mail that carries a link. `Ok(true)` when some `<a>`
/// has `{{action_url}}` as its whole `href`.
///
/// The text is judged as it reads once comments and inline tags are gone, twice:
/// without and with what a conditional comment shows to Outlook.
fn scan_html(html: &str) -> Result<bool, &'static str> {
    let mut linked = false;
    for outlook in [false, true] {
        let mut text = String::new();
        linked = walk_html(html, outlook, &mut text)?;
        if !stands_alone(&text, false) {
            return Err(
                "{{action_url}} in text must stand on its own, with a space, a line break or \
                 a block element before and after it, not inside a longer address",
            );
        }
    }
    Ok(linked)
}

/// Walks `html`, appending what it shows as text to `text`.
fn walk_html(html: &str, outlook: bool, text: &mut String) -> Result<bool, &'static str> {
    let mut rest = html;
    let mut linked = false;
    loop {
        let (run, markup) = rest.split_at(rest.find('<').unwrap_or(rest.len()));
        text.push_str(run);
        if markup.is_empty() {
            return Ok(linked);
        }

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
            if let Some(markup) = conditional_markup(body)? {
                let mut unseen = String::new();
                let shown = if outlook { &mut *text } else { &mut unseen };
                walk_html(markup, outlook, shown)?;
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
            let (name, tail) = take_name(closing).ok_or(UNREADABLE)?;
            if BLOCK_ELEMENTS.contains(&name.as_str()) {
                text.push('\n');
            }
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(UNREADABLE)?;
        } else {
            let (name, tail) = take_name(&markup[1..]).ok_or(UNREADABLE)?;
            if REFUSED_ELEMENTS.contains(&name.as_str()) {
                return Err(
                    "must not use script, svg, math, iframe, object, embed, template, link, \
                     base, form, input, button, select, option, textarea or similar elements",
                );
            }
            if BLOCK_ELEMENTS.contains(&name.as_str()) {
                text.push('\n');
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
                if attribute.starts_with("on") {
                    return Err("must not use event handler attributes (on…)");
                }
                // Compared as written: a spelling with spaces or character
                // references is refused with everything else.
                if attribute == "http-equiv" && !value.eq_ignore_ascii_case("content-type") {
                    return Err("must not use http-equiv for anything but Content-Type");
                }
                if attribute == "style" && style_attribute_loads(value) {
                    return Err(STYLE_RULE);
                }
                if value.contains(ACTION_URL_TOKEN) {
                    if name != "a" || attribute != "href" || *value != ACTION_URL_TOKEN {
                        return Err("{{action_url}} may be an attribute only as the whole href \
                                    of an <a>");
                    }
                    linked = true;
                } else if matches!(attribute.as_str(), "href" | "xlink:href")
                    && !has_allowed_scheme(value)
                {
                    return Err(
                        "a link must be an https, http or mailto address, written out \
                                up to its : with no placeholder or character reference",
                    );
                }
            }
            rest = tail;
            if name == "style" || name == "title" {
                let end = find_closing(rest, &name).ok_or(UNREADABLE)?;
                let body = &rest[..end];
                if body.contains(ACTION_URL_TOKEN) {
                    return Err("{{action_url}} must not be inside <style> or <title>");
                }
                // A style sheet can also select a link by its address and
                // fetch something for it, which sends the secret on opening.
                if name == "style" && (body.contains('[') || css_loads(body)) {
                    return Err(STYLE_RULE);
                }
                rest = &rest[end..];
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

    /// An event handler is refused however it is spelt.
    #[test]
    fn an_event_handler_attribute_is_refused() {
        for bad in [
            "<a href=\"https://x.test/\" onclick=\"go()\">x</a>",
            "<img src=\"https://x.test/a.png\" ONERROR='go()'>",
            "<body onload=\"go()\">x</body>",
            "<!--[if mso]><p onmouseover=\"go()\">x</p><![endif]-->",
        ] {
            refused(html(&format!("{LINK}{bad}")), "html_body");
        }
    }

    #[test]
    fn a_link_may_use_only_https_http_or_mailto() {
        for ok in [
            "https://x.test/a?b=1&amp;c=2",
            "HTTP://x.test/",
            " https://x.test/ ",
            "mailto:help@x.test",
            "mailto:{{email}}",
            "https://x.test/{{tenant_name}}",
            "/help",
            "help/page",
            "#top",
            "?a=1",
            "",
        ] {
            let body = format!("{LINK}<a href=\"{ok}\">x</a>");
            assert_eq!(html(&body), Ok(()), "{ok}");
        }
        for bad in [
            "javascript:go()",
            "JavaScript:go()",
            "  javascript:go()",
            "\njavascript:go()",
            "java\nscript:go()",
            "java\tscript:go()",
            "&#106;avascript:go()",
            "&#x6A;avascript:go()",
            "java&#x09;script:go()",
            "java&Tab;script:go()",
            "javascript&colon;go()",
            "&#1;javascript:go()",
            "&#32;javascript:go()",
            "data:text/html,x",
            "vbscript:x",
            "file:///etc/passwd",
            "ftp://x.test/",
            "{{username}}",
            "{{username}}:go()",
            "java{{username}}script:go()",
            "{{username}}#a",
        ] {
            for tag in ["a", "area"] {
                let body = format!("{LINK}<{tag} href=\"{bad}\">x</{tag}>");
                refused(html(&body), "html_body");
            }
        }
    }

    /// A client may drop comments and inline tags before it turns an address in
    /// the text into a link, so the text is judged as it reads without them.
    #[test]
    fn the_link_in_text_is_judged_across_comments_and_inline_tags() {
        for bad in [
            "<p>https://x.test/?u=<!-- -->{{action_url}}</p>",
            "<p>https://x.test/?u=<span>{{action_url}}</span></p>",
            "<p>https://x.test/?u=<b></b><!-- a -->{{action_url}}</p>",
            "<p>https://x.test/?u=<style>p {}</style>{{action_url}}</p>",
            "<p>{{action_url}}<!-- -->.x.test</p>",
            "<p><span>{{action_url}}</span>.x.test</p>",
            "<p><!--[if mso]>https://x.test/?u=<![endif]-->{{action_url}}</p>",
            "<p>https://x.test/?u=<!--[if mso]> <![endif]-->{{action_url}}</p>",
        ] {
            refused(html(&format!("{LINK}{bad}")), "html_body");
        }
        for ok in [
            "<p>Paste <span>this:</span> <b>{{action_url}}</b></p>",
            "<p>Paste this:</p><span>{{action_url}}</span>",
            "Paste this:<br><!-- link -->{{action_url}}<br/>Thanks",
            "<table><tr><td>Link:</td><td>{{action_url}}</td></tr></table>",
            "<!--[if mso]><p>Outlook</p><![endif]-->{{action_url}}",
        ] {
            assert_eq!(html(&format!("{LINK}{ok}")), Ok(()), "{ok}");
        }
    }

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

    /// A style sheet that loads something can tell the server what the mail
    /// shows, the link included, when the mail is merely opened.
    #[test]
    fn a_style_that_loads_something_is_refused() {
        for ok in [
            "<style>/* wide */ td { color: red; background-image: none }</style>",
            "<p style=\"font-family: &quot;Segoe UI&quot;, &#39;Arial&#39;; color: #333\">x</p>",
            "<img src=\"https://x.test/logo.png\" style='border: 0'>",
            "<td background=\"https://x.test/bg.png\">x</td>",
        ] {
            assert_eq!(html(&format!("{LINK}{ok}")), Ok(()), "{ok}");
        }
        for css in [
            "@font-face { font-family: a }",
            "@FONT-FACE{font-family:a;src:local(b)}",
            "p { background: url(https://x.test/a) }",
            "p { background: URL ( 'https://x.test/a' ) }",
            "p { background: u/**/rl(https://x.test/a) }",
            "p { background: /* url(x) */ red }",
            "p { background: /* a url(https://x.test/a) }",
            "p { background: -webkit-image-set('https://x.test/a' 1x) }",
            "p { background: Image-Set('https://x.test/a' 1x) }",
            "p { background: src('https://x.test/a') }",
            "p { src : local(a) }",
            "p { background: u\\72l(https://x.test/a) }",
            "@im/**/port 'https://x.test/a';",
            "p { content: '{{username}}' }",
        ] {
            refused(html(&format!("{LINK}<style>{css}</style>")), "html_body");
        }
        for css in [
            "background:url(https://x.test/a)",
            "background:URL(https://x.test/a)",
            "background:u/* */rl(https://x.test/a)",
            "background:u\\72l(https://x.test/a)",
            "background:u\\000072 l(https://x.test/a)",
            "background:u&#114;l(https://x.test/a)",
            "background:u&#x72l(https://x.test/a)",
            "background:url&lpar;https://x.test/a)",
            "background:u&bsol;72l(https://x.test/a)",
            "background:u&sol;**&sol;rl(https://x.test/a)",
            "background:image-set('https://x.test/a' 1x)",
            "color:{{username}}",
        ] {
            refused(
                html(&format!("{LINK}<p style=\"{css}\">x</p>")),
                "html_body",
            );
        }
    }

    /// A form sends what its fields hold, and a field may hold the link.
    #[test]
    fn form_elements_are_refused() {
        for bad in [
            "<form action=\"https://x.test/\"></form>",
            "<select name=\"a\"><option>{{action_url}}</option></select>",
            "<OPTION>a</OPTION>",
            "<optgroup label=\"a\"></optgroup>",
            "<datalist id=\"a\"></datalist>",
            "<input name=\"a\">",
            "<button name=\"a\">go</button>",
            "<isindex>",
            "<keygen name=\"a\">",
        ] {
            refused(html(&format!("{LINK}{bad}")), "html_body");
        }
    }

    /// `refresh` leaves for another page, `set-cookie` and the like do more.
    #[test]
    fn a_meta_that_acts_like_a_header_is_refused() {
        for ok in [
            "<meta charset=\"utf-8\">",
            "<meta name='viewport' content='width=device-width'/>",
            "<META HTTP-EQUIV=\"content-TYPE\" content=\"text/html; charset=utf-8\">",
        ] {
            assert_eq!(html(&format!("{ok}{LINK}")), Ok(()), "{ok}");
        }
        for value in [
            "refresh",
            "REFRESH",
            " refresh ",
            "re&#102;resh",
            "refre&#x73;h",
            "Content-Security-Policy",
            "content-type&#0;",
            " content-type",
            "",
        ] {
            let bad = format!("<Meta Http-Equiv='{value}' content='0;url=https://x.test/'>");
            refused(html(&format!("{bad}{LINK}")), "html_body");
        }
        let hidden = "<!--[if mso]><meta http-equiv=\"refresh\" content=\"0\"><![endif]-->";
        refused(html(&format!("{hidden}{LINK}")), "html_body");
    }

    /// Outlook reads a conditional comment as markup, so it is held to the
    /// rules of the rest and leaves nothing open.
    #[test]
    fn a_conditional_comment_is_checked_as_markup() {
        for ok in [
            "<!-- a note about [if] and tables: a < b -->",
            "<!--[if mso]><table role=\"presentation\"><tr><td><![endif]--><p>x</p>\
             <!--[if mso]></td></tr></table><![endif]-->",
            "<!--[if (gte mso 9)|(IE)]><v:rect fill=\"true\"></v:rect><![endif]-->",
            "<!--[IF MSO]><style>td { color: red }</style><![ENDIF]-->",
            "<!--[if !mso]><!--><p>x</p><!--<![endif]-->",
            "<!--[if !mso]><!-- --><p>x</p><!--<![endif]-->",
        ] {
            assert_eq!(html(&format!("{ok}{LINK}")), Ok(()), "{ok}");
        }
        for bad in [
            "<!--[if mso]><img src=\"https://x.test/?u=<![endif]-->",
            "<!--[if mso]><img alt='<![endif]-->",
            "<!--[if mso]><p <![endif]-->",
            "<!--[if mso]><style><![endif]-->",
            "<!--[if mso]><style>p{background:url(https://x.test/a)}</style><![endif]-->",
            "<!--[if mso]><script>x</script><![endif]-->",
            "<!--[if mso]><!-- <![endif]-->",
            "<!--[if mso]><![endif]><img alt='<![endif]-->",
            "<!--[if mso]><p>x</p>-->",
            "<!--[if mso]-->",
            "<!-- [if mso]><img alt='<![endif]-->",
            "<!--[ if mso]><img alt='<![endif]-->",
            "<!--[if mso>]><img alt='<![endif]-->",
            "<!-- <![if mso]><img alt='<![endif]> -->",
            "<![if mso]><p>x</p><![endif]>",
        ] {
            refused(html(&format!("{bad}{LINK}")), "html_body");
        }
    }

    /// A client that makes a link of an address takes what follows into it.
    #[test]
    fn the_link_in_text_ends_at_a_space_a_tag_or_the_end() {
        for ok in [
            "<p>{{action_url}}</p>",
            "<p>{{action_url}} now</p>",
            "{{action_url}}",
        ] {
            assert_eq!(html(&format!("{LINK}{ok}")), Ok(()), "{ok}");
        }
        for bad in [
            "<p>{{action_url}}.example</p>",
            "<p>{{action_url}}.</p>",
            "<p>see {{action_url}}&amp;a=b</p>",
            "<p>{{action_url}}{{username}}</p>",
        ] {
            refused(html(&format!("{LINK}{bad}")), "html_body");
        }
        let text = |body| check_template(TemplateKind::PasswordReset, "s", LINK, body);
        for ok in [
            "{{action_url}}",
            "{{action_url}}\nend",
            "a {{action_url}}<b",
        ] {
            assert_eq!(text(ok), Ok(()), "{ok}");
        }
        for bad in [
            "{{action_url}}.example",
            "{{action_url}}, please",
            "{{action_url}}>",
            "<{{action_url}}.example>",
        ] {
            refused(text(bad), "text_body");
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
