//! The binary's subcommands, parsed as data rather than matched inline.
//!
//! `main.rs` cannot be linked from an integration test, so argv handling that
//! lives there is untestable by construction — which is how
//! `tests/healthcheck.rs` ended up re-implementing the probe it meant to test.
//! This module is the parse, as a pure function over the arguments, so the
//! table of what the binary answers to is checkable.
//!
//! Deliberately not `clap`. The binary answers to six subcommands and
//! otherwise serves; a dependency that renders help for an argument surface
//! this small would be more code than it replaces, and the one thing this has
//! to get right — an incomplete `setup-token` or `rekey` never silently
//! starting a server — is one branch each.

/// What the binary was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Run the server. The default, and what an unrecognised argument still
    /// means: a deployment that passes an extra flag keeps booting.
    Serve,
    /// `healthcheck` — probe `/health` and exit 0 on 2xx (D-09).
    Healthcheck,
    /// `--dump-openapi` — print the OpenAPI document and exit (FND-01).
    DumpOpenApi,
    /// `--dump-crypto-policy` — print the registry of cryptographic
    /// algorithms as JSON and exit (#1107); `scripts/gen-cbom.py` reads it.
    DumpCryptoPolicy,
    /// `setup-token --remint` — replace the bootstrap setup token on a
    /// deployment nobody has bootstrapped yet (DF-019).
    RemintSetupToken,
    /// `rekey` — re-encrypt the stored values, or count them (#1105).
    Rekey(Rekey),
    /// `verify-audit` — compare the audit log with its signatures (TA-25).
    VerifyAudit,
    /// A subcommand that was recognised but not completed. Carries the line to
    /// print; the binary exits 2 rather than booting.
    Usage(&'static str),
}

/// A complete `rekey` command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rekey {
    /// What to do.
    pub action: RekeyAction,
    /// The only table to go through, by its database name.
    pub table: Option<&'static str>,
}

/// What `rekey` was asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyAction {
    /// No flag: write the new form under the current key.
    Run,
    /// `--status`: count the values per table.
    Status,
    /// `--dry-run`: what [`Self::Run`] would do.
    DryRun,
    /// `--to-legacy`: write the 1.8 form under the current key.
    ToLegacy,
}

const REKEY_USAGE: &str =
    "usage: axiam-server rekey [--status | --dry-run | --to-legacy] [--table <database table>]";

/// The arguments after `rekey`. Anything that is not a complete command is its
/// usage: a guess could change stored values, or start a server.
fn parse_rekey(args: &[String]) -> Command {
    let mut action = None;
    let mut table = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let refused = match arg {
            "--status" => action.replace(RekeyAction::Status).is_some(),
            "--dry-run" => action.replace(RekeyAction::DryRun).is_some(),
            "--to-legacy" => action.replace(RekeyAction::ToLegacy).is_some(),
            "--table" => {
                let known = args.next().and_then(|name| {
                    axiam_db::repository::rekey_tables()
                        .into_iter()
                        .find(|table| *table == name)
                });
                known.is_none() || table.replace(known).is_some()
            }
            _ => true,
        };
        if refused {
            return Command::Usage(REKEY_USAGE);
        }
    }
    Command::Rekey(Rekey {
        action: action.unwrap_or(RekeyAction::Run),
        table: table.flatten(),
    })
}

/// Parse `args` — the whole of `std::env::args()`, program name included.
#[must_use]
pub fn parse(args: &[String]) -> Command {
    match args.get(1).map(String::as_str) {
        Some("healthcheck") => Command::Healthcheck,
        Some("--dump-openapi") => Command::DumpOpenApi,
        Some("--dump-crypto-policy") => Command::DumpCryptoPolicy,
        // `setup-token` alone must not fall through to `Serve`: an operator
        // who mistypes the flag would otherwise start a second server against
        // the production datastore and read it as the command having done
        // nothing.
        Some("setup-token") => match args.get(2).map(String::as_str) {
            Some("--remint") => Command::RemintSetupToken,
            _ => Command::Usage("usage: axiam-server setup-token --remint"),
        },
        Some("rekey") => parse_rekey(&args[2..]),
        Some("verify-audit") => match args.len() {
            2 => Command::VerifyAudit,
            _ => Command::Usage("usage: axiam-server verify-audit"),
        },
        // `rekey` behind its own flags, as in `--status rekey`.
        _ if args.iter().skip(1).any(|arg| arg == "rekey") => Command::Usage(REKEY_USAGE),
        _ => Command::Serve,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(rest: &[&str]) -> Vec<String> {
        std::iter::once("axiam-server")
            .chain(rest.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn no_arguments_means_serve() {
        assert_eq!(parse(&argv(&[])), Command::Serve);
    }

    #[test]
    fn the_existing_two_subcommands_are_unchanged() {
        assert_eq!(parse(&argv(&["healthcheck"])), Command::Healthcheck);
        assert_eq!(parse(&argv(&["--dump-openapi"])), Command::DumpOpenApi);
    }

    #[test]
    fn verify_audit_takes_no_arguments() {
        assert_eq!(parse(&argv(&["verify-audit"])), Command::VerifyAudit);
        assert!(matches!(
            parse(&argv(&["verify-audit", "--help"])),
            Command::Usage(_)
        ));
    }

    #[test]
    fn dump_crypto_policy_is_recognised() {
        assert_eq!(
            parse(&argv(&["--dump-crypto-policy"])),
            Command::DumpCryptoPolicy
        );
    }

    #[test]
    fn setup_token_remint_is_recognised() {
        assert_eq!(
            parse(&argv(&["setup-token", "--remint"])),
            Command::RemintSetupToken
        );
    }

    /// The branch that matters: `setup-token` with the flag missing or
    /// mistyped must not boot a server.
    #[test]
    fn setup_token_without_the_flag_is_usage_not_serve() {
        for rest in [
            vec!["setup-token"],
            vec!["setup-token", "--print"],
            vec!["setup-token", "remint"],
            vec!["setup-token", "--remint=yes"],
        ] {
            assert!(
                matches!(parse(&argv(&rest)), Command::Usage(_)),
                "{rest:?} must not start a server"
            );
        }
    }

    #[test]
    fn a_complete_rekey_command_is_recognised() {
        let rekey = |action, table| Command::Rekey(Rekey { action, table });
        for (rest, command) in [
            (vec!["rekey"], rekey(RekeyAction::Run, None)),
            (vec!["rekey", "--status"], rekey(RekeyAction::Status, None)),
            (vec!["rekey", "--dry-run"], rekey(RekeyAction::DryRun, None)),
            (
                vec!["rekey", "--to-legacy"],
                rekey(RekeyAction::ToLegacy, None),
            ),
            (
                vec!["rekey", "--table", "webhook"],
                rekey(RekeyAction::Run, Some("webhook")),
            ),
            (
                vec!["rekey", "--table", "export_job", "--status"],
                rekey(RekeyAction::Status, Some("export_job")),
            ),
        ] {
            assert_eq!(parse(&argv(&rest)), command, "{rest:?}");
        }
    }

    /// Every other command line that names `rekey` prints the usage: it neither
    /// guesses what to rewrite nor starts a server.
    #[test]
    fn an_incomplete_or_contradictory_rekey_is_usage() {
        for rest in [
            vec!["rekey", "status"],
            vec!["rekey", ""],
            vec!["rekey", "--status=yes"],
            vec!["rekey", "--dryrun"],
            vec!["rekey", "--help"],
            vec!["rekey", "--status", "--status"],
            vec!["rekey", "--status", "--dry-run"],
            vec!["rekey", "--dry-run", "--to-legacy"],
            vec!["rekey", "--table"],
            vec!["rekey", "--table", "--status"],
            vec!["rekey", "--table", "webhooks"],
            vec!["rekey", "--table", "role"],
            vec!["rekey", "--table=webhook"],
            vec!["rekey", "--table", "webhook", "--table", "user"],
            vec!["rekey", "--table", "webhook", "--table", "webhook"],
            vec!["--status", "rekey"],
            vec!["--table", "webhook", "rekey"],
        ] {
            assert!(
                matches!(parse(&argv(&rest)), Command::Usage(line) if line.contains("rekey")),
                "{rest:?}"
            );
        }
    }

    /// The I4 twin: an argument the binary does not know still serves, which
    /// is what it did before this module existed.
    #[test]
    fn an_unrecognised_argument_still_serves() {
        assert_eq!(parse(&argv(&["--verbose"])), Command::Serve);
        assert_eq!(parse(&argv(&["serve"])), Command::Serve);
    }
}
