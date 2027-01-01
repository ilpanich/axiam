//! TA-01 (M-1) — every place that writes an account's address is listed here
//! with what it says about who vouches for it. A new one fails this test until
//! somebody has decided that.
//!
//! The records stay safe without it: a write that says nothing leaves an
//! address nobody vouches for. What this catches is the writer that should
//! have said something, and the raw statement that goes round the repository.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file under crates/, writers in it, what they record)`.
const WRITERS: &[(&str, usize, &str)] = &[
    (
        "axiam-api-rest/src/handlers/account_lock_reports.rs",
        1,
        "the reviewer's unlock sets `email_verified_at` in the same write: `verification`",
    ),
    (
        "axiam-api-rest/src/handlers/bootstrap.rs",
        1,
        "the first administrator, set up by the operator: `administrator`",
    ),
    (
        "axiam-api-rest/src/handlers/users.rs",
        2,
        "a creation: `administrator`; an update: `administrator`, or nobody for one's own account",
    ),
    (
        "axiam-auth/src/new_account.rs",
        2,
        "a reactor's patch changes the request, which keeps its writer; the directory's account \
         is created with `directory`",
    ),
    (
        "axiam-auth/src/service/directory.rs",
        1,
        "the first directory sign-in creates the account: `directory`",
    ),
    (
        "axiam-db/src/repository/account_lock_report.rs",
        1,
        "the previous, verified address comes back: `verification`; kept otherwise, as the \
         holder's claim",
    ),
    (
        "axiam-db/src/repository/email_verification_token.rs",
        2,
        "not an account: the address a token is mailed to",
    ),
    (
        "axiam-db/src/repository/user.rs",
        4,
        "`update` and `create_with_consent` record what the caller says, \
         `create_directory_account` records `directory`, `create_with_id` records nobody",
    ),
    ("axiam-directory/src/sync.rs", 1, "a sync run: `directory`"),
    (
        "axiam-federation/src/provisioning.rs",
        1,
        "a first federated sign-in: nobody, the provider reported the address (D-25)",
    ),
    (
        "axiam-scim/src/patch.rs",
        1,
        "the parsed value of a `PATCH`, written by `users.rs`",
    ),
    (
        "axiam-scim/src/users.rs",
        3,
        "a creation, a `PUT`, a `PATCH`: `scim`, or nobody for the caller's own account",
    ),
];

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !path.ends_with("tests") {
                sources(&path, found);
            }
        } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

/// The text of the brace group that `text` starts in.
fn group(text: &str) -> &str {
    let mut depth = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 1 => return &text[..=i],
            '}' => depth -= 1,
            _ => {}
        }
    }
    text
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether a line of a struct literal names the field `email`.
fn names_email(literal: &str) -> bool {
    literal
        .lines()
        .map(str::trim)
        .any(|line| line.starts_with("email:") || line == "email,")
}

/// How many times `text` writes an address: a SurrealQL assignment of `email`,
/// a `CreateUser`, `CreateDirectoryAccount` or `UpdateUser` that carries one,
/// or an assignment to such a field.
fn writers(text: &str) -> usize {
    let assigned = text
        .match_indices("email = ")
        .filter(|(at, _)| {
            let before = text[..*at].chars().next_back();
            let line = text[..*at].rsplit('\n').next().unwrap_or_default();
            let after = &text[at + "email = ".len()..];
            let compares = ["WHERE", "AND ", "IF ", "//"]
                .iter()
                .any(|word| line.contains(word));
            !before.is_some_and(is_word)
                && !compares
                && !line.trim_start().starts_with("let ")
                && (after.starts_with('$')
                    || after.starts_with('\'')
                    || before == Some('.')
                    || before == Some('*'))
        })
        .count();
    let built = ["CreateUser {", "CreateDirectoryAccount {", "UpdateUser {"]
        .iter()
        .flat_map(|name| text.match_indices(name))
        .filter(|(at, _)| {
            let before = &text[..*at];
            !before.ends_with(is_word)
                && !["struct ", "for ", "-> ", "let "]
                    .iter()
                    .any(|w| before.ends_with(w))
                && names_email(group(&text[*at..]))
        })
        .count();
    assigned + built
}

#[test]
fn every_writer_of_an_address_is_accounted_for() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut found = BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        // Up to the unit tests.
        let shipped = ["\n#[cfg(test)]\nmod ", "\n#[cfg(test)]\npub(crate) mod "]
            .iter()
            .fold(text.as_str(), |t, tests| t.split(tests).next().unwrap());
        let count = writers(shipped);
        if count > 0 {
            let name = file.strip_prefix(crates).unwrap();
            found.insert(name.to_string_lossy().replace('\\', "/"), count);
        }
    }
    let listed: BTreeMap<String, usize> = WRITERS
        .iter()
        .map(|(file, count, decision)| {
            assert!(!decision.is_empty());
            ((*file).to_owned(), *count)
        })
        .collect();
    assert_eq!(
        found, listed,
        "a writer of an account's address came, went or moved: decide who vouches for the \
         address it writes (`UpdateUser::email_vouched_by`, `email_provenance`) and list it"
    );
}

/// The gate can fail: each form it looks for is one it finds.
#[test]
fn the_gate_sees_each_form_of_a_writer() {
    for writer in [
        "UPDATE user SET email = $email",
        "    email = $notice.old_email, email_verified_at = NONE",
        "input.email = Some(address);",
        "*email = Some(value);",
        "let u = UpdateUser {\n    email: Some(new),\n    ..Default::default()\n};",
        "CreateUser {\n    tenant_id,\n    email,\n}",
    ] {
        assert_eq!(writers(writer), 1, "{writer}");
    }
    for other in [
        "SELECT * FROM user WHERE email = $email",
        "external_email = $external_email",
        "let email = $email",
        "UpdateUser {\n    status: None,\n}",
        "pub struct UpdateUser {\n    email: Option<String>,\n}",
    ] {
        assert_eq!(writers(other), 0, "{other}");
    }
}
