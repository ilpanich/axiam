//! The two origin lists (`AXIAM__SERVER__CORS_ALLOWED_ORIGINS`,
//! `AXIAM__AUTH__SSO_SPA_ORIGINS`) are checked when the configuration is
//! loaded. The server is run without any infrastructure: the check comes
//! first, and everything after it fails for lack of a token signing key.

use std::process::Command;

/// Everything the server printed before it stopped.
fn start_with(env: &[(&str, &str)]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_axiam-server"))
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("the server binary runs");
    assert!(!output.status.success(), "it cannot serve in this test");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

const CORS: &str = "AXIAM__SERVER__CORS_ALLOWED_ORIGINS";
const SSO: &str = "AXIAM__AUTH__SSO_SPA_ORIGINS";
/// Printed by the first check after the lists'.
const PAST_THE_CHECK: &str = "token signing key is not configured";

#[test]
fn a_wildcard_or_unparsable_cors_entry_stops_the_start_at_once() {
    for value in [
        "*",
        "https://app.example.test,*",
        "https://app example.test",
    ] {
        let text = start_with(&[(CORS, value)]);
        assert!(text.contains(CORS), "{value:?}: {text}");
        assert!(!text.contains(PAST_THE_CHECK), "{value:?} was not refused");
    }
}

#[test]
fn an_entry_that_cannot_work_is_named_and_the_start_goes_on() {
    for (entry, expected) in [
        (
            "https://app.example.test/",
            "write it as `https://app.example.test`",
        ),
        (
            "https://app.example.test/spa",
            "write it as `https://app.example.test`",
        ),
        (
            "https://app.example.test:443",
            "write it as `https://app.example.test`",
        ),
        (
            "https://App.Example.test",
            "write it as `https://app.example.test`",
        ),
        ("app.example.test", "scheme://host"),
        ("null", "is ignored"),
        ("http://intranet.example.test", "credentials"),
    ] {
        let text = start_with(&[(CORS, entry)]);
        let warned = text.lines().any(|line| {
            line.contains("WARN")
                && line.contains(CORS)
                && line.contains(entry)
                && line.contains(expected)
        });
        assert!(warned, "{entry:?}: {text}");
        assert!(text.contains(PAST_THE_CHECK), "{entry:?} stopped the start");
    }
}

/// The sign-in list never stops the start.
#[test]
fn an_unusable_sign_in_origin_is_named() {
    for entry in ["*", "app.example.test"] {
        let text = start_with(&[(SSO, entry)]);
        let warned = text
            .lines()
            .any(|l| l.contains("WARN") && l.contains(SSO) && l.contains(entry));
        assert!(warned, "{entry:?}: {text}");
        assert!(text.contains(PAST_THE_CHECK));
    }
}

#[test]
fn usable_lists_are_not_warned_about() {
    let text = start_with(&[
        (CORS, "https://app.example.test,http://localhost:5173"),
        (SSO, "https://app.example.test/"),
    ]);
    assert!(!text.contains(CORS) && !text.contains(SSO), "{text}");
    assert!(text.contains(PAST_THE_CHECK));
}
