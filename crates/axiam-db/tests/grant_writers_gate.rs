//! TA-03 (F-04, M-4) — every place that writes or removes a grant, a role
//! assignment or a group membership is listed here with what it does about the
//! four-eyes question (`grant.pre_assign`). A new one fails this test until
//! somebody has decided that.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file under crates/, writers in it, whether the hook is asked)`.
const WRITERS: &[(&str, usize, &str)] = &[
    (
        "axiam-api-rest/src/handlers/bootstrap.rs",
        1,
        "not asked: the first administrator, before anybody could register a reactor",
    ),
    (
        "axiam-api-rest/src/handlers/groups.rs",
        4,
        "two additions: asked if the group holds a role; two removals: never asked",
    ),
    (
        "axiam-api-rest/src/handlers/permissions.rs",
        2,
        "the grant: asked; the revocation: asked if it takes a deny away",
    ),
    (
        "axiam-api-rest/src/handlers/roles.rs",
        6,
        "three assignments: asked; three removals: asked if the role denies something",
    ),
    (
        "axiam-core/src/subject_credentials.rs",
        2,
        "not asked: a deleted user loses what they held",
    ),
    (
        "axiam-db/src/repository/group.rs",
        8,
        "the repository: its callers ask; the deletion of a group is never asked about",
    ),
    (
        "axiam-db/src/repository/permission.rs",
        5,
        "the repository: its callers ask, also before a permission is deleted that a role denies",
    ),
    (
        "axiam-db/src/repository/role.rs",
        10,
        "the repository: its callers ask, also before a role is deleted that denies something",
    ),
    (
        "axiam-db/src/repository/service_account.rs",
        2,
        "not asked: a deleted service account loses what it held",
    ),
    (
        "axiam-db/src/schema.rs",
        1,
        "not asked: a migration fills in the key of the assignments that exist",
    ),
    (
        "axiam-db/src/seeder.rs",
        7,
        "not asked: the server's own roles, at its start and when a tenant is created",
    ),
    (
        "axiam-directory/src/mapper.rs",
        2,
        "the addition, at sign-in and in a sync run: asked if the group holds a role, and left \
         out if refused; the removal: never asked",
    ),
    (
        "axiam-scim/src/groups.rs",
        6,
        "the additions of a `PUT` and a `PATCH`: asked once for the request, if the group holds \
         a role; a new group holds none; the removals: never asked",
    ),
    (
        "axiam-server/src/cleanup.rs",
        1,
        "not asked: the purge of a deleted user",
    ),
];

/// The edges that give somebody something.
const EDGES: [&str; 3] = ["grants", "has_role", "member_of"];

/// The repository methods that write them, without `_claimed`.
const METHODS: [&str; 13] = [
    "add_member",
    "add_directory_member",
    "add_service_account_member",
    "remove_member",
    "remove_members",
    "remove_directory_member",
    "remove_service_account_member",
    "grant_to_role",
    "grant_to_role_with_scopes",
    "grant_to_role_with_effect",
    "revoke_from_role",
    "assign_to_",
    "unassign_from_",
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

/// Whether a SurrealQL statement that starts at `text` names one of the edges
/// as what it writes. A string that continues on the next line is one line.
fn writes_an_edge(text: &str) -> bool {
    let line = text.replace("\\\n", " ");
    let statement = line.split(['\n', ';', '"']).next().unwrap_or_default();
    let mut words = statement
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty());
    match words.next() {
        Some("RELATE") => words.any(|word| EDGES.contains(&word)),
        Some("INSERT") => words
            .take_while(|word| *word != "VALUES")
            .any(|word| EDGES.contains(&word)),
        // `DELETE FROM x`, `DELETE x`, `UPDATE x`, `UPDATE ONLY x`, `CREATE x`.
        _ => words
            .find(|word| !["FROM", "ONLY"].contains(word))
            .is_some_and(|word| EDGES.contains(&word)),
    }
}

/// How many times `text` writes one of the edges: a statement, or a call of a
/// repository method.
fn writers(text: &str) -> usize {
    let code: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    let statements = [
        "RELATE ", "INSERT ", "DELETE ", "UPDATE ", "UPSERT ", "CREATE ",
    ]
    .iter()
    .flat_map(|verb| code.match_indices(verb))
    .filter(|(at, _)| writes_an_edge(&code[*at..]))
    .count();
    let calls = code
        .match_indices('.')
        .filter(|(at, _)| {
            let name: String = code[at + 1..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let called = code[at + 1 + name.len()..].starts_with('(');
            let name = name.trim_end_matches("_claimed");
            called
                && METHODS
                    .iter()
                    .any(|m| name == *m || (m.ends_with('_') && name.starts_with(m)))
        })
        .count();
    statements + calls
}

#[test]
fn every_writer_of_a_grant_is_accounted_for() {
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
        let shipped = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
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
        "a writer of a grant, a role assignment or a group membership came, went or moved: \
         decide whether `grant.pre_assign` is asked first (`axiam_api_rest::grant_approval`, \
         `axiam_core::membership_approval`) and list it"
    );
}

/// The gate can fail: each form it looks for is one it finds.
#[test]
fn the_gate_sees_each_form_of_a_writer() {
    for writer in [
        "RELATE user:`{u}` -> member_of -> group:`{g}`;",
        "RELATE {table}:`{id}` -> has_role -> role:`{r}` SET inherit = true",
        "RELATE role:`{r}` -> grants -> \\\n    permission:`{p}`",
        "INSERT RELATION INTO grants $rows",
        "DELETE FROM grants WHERE in = $role",
        "LET $removed = (DELETE has_role WHERE in = $user)",
        "UPDATE ONLY grants SET effect = 'allow'",
        "groups.add_member(t, u, g)",
        "    .assign_to_user_claimed(t, u, r, scope, claim)",
        "roles.unassign_from_group(t, g, r, None)",
        "permissions.grant_to_role_with_effect(t, r, p, vec![], effect)",
    ] {
        assert_eq!(writers(writer), 1, "{writer}");
    }
    for other in [
        "SELECT * FROM has_role WHERE in = $user",
        "RELATE resource:`{a}` -> child_of -> resource:`{b}`",
        "DELETE session WHERE user IN (SELECT VALUE in FROM has_role)",
        "// DELETE grants WHERE in = $role",
        "async fn add_member(&self) {}",
        "groups.get_member_ids(t, g)",
    ] {
        assert_eq!(writers(other), 0, "{other}");
    }
}
