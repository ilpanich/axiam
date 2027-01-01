//! TA-14 (F-17): the erasure clears identifying metadata by name, so a key a
//! producer adds later would survive it unseen. This reads the source of every
//! crate that writes audit rows and requires each key that can name a person to
//! be known: cleared by the erasure, or recorded here as naming something else.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use axiam_db::repository::erased_metadata_keys;

/// Words that make a key (split at `_`) a candidate for naming a person, beside
/// every `*_id`, `*_ids` and `*_by`.
const PERSON_WORDS: &[&str] = &[
    "account",
    "accounts",
    "actor",
    "address",
    "approver",
    "contact",
    "dn",
    "email",
    "external",
    "grantee",
    "holder",
    "ip",
    "login",
    "member",
    "members",
    "name",
    "nameid",
    "owner",
    "person",
    "phone",
    "principal",
    "recipient",
    "requester",
    "sub",
    "subject",
    "uid",
    "upn",
    "user",
    "username",
];

/// Candidates that name no person: record and configuration ids, names of
/// things, flags and counts.
const NOT_PERSONAL: &[&str] = &[
    // Record, configuration and client ids; names of things; flags and counts.
    "accounts_examined",
    "accounts_skipped",
    "accounts_unlinked",
    "actor_label",
    "actor_tenant_id",
    "actor_type",
    "allowed_client_ids",
    "audit_export_receipt_id",
    "ca_certificate_id",
    "callback_config_id",
    "certificate_id",
    "change_id",
    "client_id",
    "config_id",
    "credential_id",
    "delivery_id",
    "denied_by",
    "directory_accounts",
    "entity_id",
    "external_id_not_known_immutable",
    "federation_config_id",
    "federation_link_id",
    "filter_id",
    "filter_ids",
    "idp_entity_id",
    "group_id",
    "invitation_id",
    "issuer_ca_id",
    "link_offer_id",
    "live_directory_accounts",
    "managed_by",
    "manages_accounts",
    "org_name",
    "organization_id",
    "permission_id",
    "previous_address_restored",
    "previous_allowed_client_ids",
    "previous_manages_accounts",
    "provider_name",
    "reactor_id",
    "receipt_id",
    "receiver_client_id",
    "report_id",
    "resource_id",
    "response_id",
    "retired_credential_id",
    "role_id",
    "role_name",
    "scope_ids",
    "segment_id",
    "service_account_id",
    "session_id",
    "sp_id",
    "subject_format",
    "tenant_id",
    "tenant_name",
    "token_client_id",
    "token_id",
    "user_name_from",
    "valve_min_accounts",
    "vlan_id",
    // Keys of mail contexts and of the Art. 15 export document, not of audit
    // rows.
    "address",
    "ip_address",
    "new_email",
    "phone_number",
    "phone_number_verified",
    // Reduced to a browser family at collection.
    "user_agent",
];

fn can_name_a_person(key: &str) -> bool {
    key.ends_with("_id")
        || key.ends_with("_ids")
        || key.ends_with("_by")
        || key.split('_').any(|word| PERSON_WORDS.contains(&word))
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

/// The file without its trailing test module.
fn without_tests(source: &str) -> &str {
    let mut from = 0;
    while let Some(at) = source[from..].find("#[cfg(test)]\n") {
        let at = from + at;
        let mut rest = &source[at + "#[cfg(test)]\n".len()..];
        while rest.starts_with("#[") {
            rest = rest.split_once('\n').map_or("", |(_, tail)| tail);
        }
        let item = rest
            .trim_start_matches("pub(crate) ")
            .trim_start_matches("pub ");
        if item.starts_with("mod ") && item.lines().next().is_some_and(|l| l.ends_with('{')) {
            return &source[..at];
        }
        from = at + 1;
    }
    source
}

/// Whether the file writes audit rows, itself or through a helper.
fn writes_audit_rows(source: &str) -> bool {
    [
        "CreateAuditLogEntry",
        "AuditSupplementalRow",
        "AuditRequestMetadata",
    ]
    .iter()
    .any(|marker| source.contains(marker))
        || source.match_indices("audit").any(|(at, _)| {
            // A call of a function with "audit" in its name.
            source[at..]
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .starts_with('(')
        })
}

/// The string literal `rest` starts with, and what follows it.
fn literal(rest: &str) -> Option<(&str, &str)> {
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let (text, after) = (&rest[..end], &rest[end + 1..]);
    (!text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some((text, after))
}

/// The keys of the `json!` objects, `metadata["…"]` writes and map inserts.
fn metadata_keys(source: &str) -> Vec<&str> {
    let mut keys = Vec::new();
    for (at, marker) in source.match_indices("json!(") {
        let body = &source[at + marker.len()..];
        let mut depth = 1usize;
        let end = body
            .char_indices()
            .find(|(_, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .map_or(body.len(), |(i, _)| i);
        let body = &body[..end];
        for (quote, _) in body.match_indices('"') {
            if let Some((key, after)) = literal(&body[quote..]) {
                let after = after.trim_start();
                if after.starts_with(':') && !after.starts_with("::") {
                    keys.push(key);
                }
            }
        }
    }
    for marker in ["metadata[", ".insert("] {
        for (at, found) in source.match_indices(marker) {
            if let Some((key, _)) = literal(source[at + found.len()..].trim_start()) {
                keys.push(key);
            }
        }
    }
    keys
}

#[test]
fn every_metadata_key_that_can_name_a_person_is_known_to_the_erasure() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }

    let mut found: BTreeMap<String, String> = BTreeMap::new();
    let mut producers = 0;
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let source = without_tests(&text);
        if !writes_audit_rows(source) {
            continue;
        }
        producers += 1;
        for key in metadata_keys(source) {
            if can_name_a_person(key) {
                let file = path.strip_prefix(crates).unwrap().display().to_string();
                found.entry(key.to_owned()).or_insert(file);
            }
        }
    }
    // The scan itself: these are written today.
    assert!(producers > 40, "only {producers} producers found");
    for key in [
        "user_id",
        "external_subject",
        "external_account",
        "queried_subject",
    ] {
        assert!(found.contains_key(key), "the scan no longer sees `{key}`");
    }

    let erased = erased_metadata_keys();
    let unknown: Vec<String> = found
        .iter()
        .filter(|(key, _)| !erased.contains(&key.as_str()) && !NOT_PERSONAL.contains(&key.as_str()))
        .map(|(key, file)| format!("{key} ({file})"))
        .collect();
    assert!(
        unknown.is_empty(),
        "audit metadata keys unknown to the Art. 17 erasure. If a value can identify a person, \
         clear it in `SurrealAuditLogRepository::pseudonymize_actor` and list the key in \
         `erased_metadata_keys`; if not, list it in NOT_PERSONAL here:\n{}",
        unknown.join("\n")
    );
}
