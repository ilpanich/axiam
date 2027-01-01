//! `axiam-server rekey` (#1105): re-encrypt the stored values, or count them,
//! beside a running server.
//!
//! It needs the configuration, the secret provider and the datastore, and
//! nothing else: no migration, no lease, no listener, no broker. What it does to
//! the rows is [`axiam_db::repository::SurrealRekey`].

use std::fmt::Write as _;

use axiam_core::at_rest::{AT_REST_FORMAT_VAR, AtRestFormat};
use axiam_core::error::AxiamResult;
use axiam_core::secrets as keys;
use axiam_db::DbHandle;
use axiam_db::repository::{RekeyMode, RekeyReport, SurrealRekey, rekey_tables};
use surrealdb::Connection;

use crate::boot::{AppConfig, secret_provider};
use crate::cli::{Rekey, RekeyAction};

/// Done.
pub const DONE: i32 = 0;
/// The configuration or the database failed, a value does not open, or the
/// database refused a row.
pub const FAILED: i32 = 1;
/// Not allowed in the configured format. Nothing was changed.
pub const REFUSED: i32 = 2;
/// Rows are left that changed each time the command came to them. Running it
/// again is all there is to do.
pub const INCOMPLETE: i32 = 3;

/// Run the command with the configuration of this process and give its exit
/// code.
pub async fn run(command: Rekey) -> i32 {
    // Before the configuration: reading that warns too. The caller may have a
    // subscriber already.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    let mut config = match AppConfig::load() {
        Ok(config) => config,
        Err(e) => return failed("the configuration cannot be read", &e),
    };
    // Refused before anything is read, where the configuration settles it.
    // Otherwise the database does, and `execute` checks.
    if config.at_rest_format_is_set
        && let Err(refused) = check_format(command.action, config.auth.at_rest_format)
    {
        eprintln!("{refused}");
        return REFUSED;
    }
    axiam_core::tls::install_outbound_default(config.outbound_tls.prefer_strongest_kex);
    if let Err(e) = read_secrets(&mut config).await {
        return failed("the secrets cannot be read", &e);
    }
    let pool = match axiam_db::DbPool::connect_beside_servers(&config.db).await {
        Ok(pool) => pool,
        Err(e) => return failed("could not connect to the datastore", &e),
    };
    match axiam_db::installation_at_rest_format(&pool.handle_for_repo().current()).await {
        Ok(installation) => config.settle_at_rest_format(installation),
        Err(e) => return failed("the datastore cannot be read", &e),
    }
    execute(pool.handle_for_repo(), &config, command).await
}

fn failed(what: &str, error: &dyn std::fmt::Display) -> i32 {
    eprintln!("{what}: {error}");
    FAILED
}

/// The encryption keys and the datastore credentials, as the server reads them.
async fn read_secrets(config: &mut AppConfig) -> AxiamResult<()> {
    let provider = secret_provider().await?;
    config.read_encryption_keys(provider.as_ref())?;
    read_db_credentials(config, provider.as_ref())
}

pub(crate) fn read_db_credentials(
    config: &mut AppConfig,
    provider: &dyn keys::SecretProvider,
) -> AxiamResult<()> {
    for (name, target) in [
        (keys::DB_USERNAME, &mut config.db.username),
        (keys::DB_PASSWORD, &mut config.db.password),
    ] {
        if let Some(value) = provider.get_secret(name)? {
            *target = (*value).clone();
        }
    }
    Ok(())
}

/// Whether `action` may run while the servers write `format`. The other
/// direction would be undone, row by row, by the servers themselves.
///
/// # Errors
///
/// The line to print instead of running.
pub fn check_format(action: RekeyAction, format: AtRestFormat) -> Result<(), String> {
    let new = matches!(format, AtRestFormat::Envelope | AtRestFormat::EnvelopeOnly);
    match action {
        RekeyAction::Run if !new => Err(format!(
            "refused, nothing was changed: rekey writes the new form, and needs \
             {AT_REST_FORMAT_VAR}=envelope (or envelope_only) on every replica first"
        )),
        RekeyAction::ToLegacy if new => Err(format!(
            "refused, nothing was changed: rekey --to-legacy writes the 1.8 form, and needs \
             {AT_REST_FORMAT_VAR}=compat_1_8 on every replica first"
        )),
        _ => Ok(()),
    }
}

/// Go through the tables on `db`, print the result and give the exit code.
pub async fn execute<C: Connection>(db: DbHandle<C>, config: &AppConfig, command: Rekey) -> i32 {
    if let Err(refused) = check_format(command.action, config.auth.at_rest_format) {
        eprintln!("{refused}");
        return REFUSED;
    }
    let mode = match command.action {
        RekeyAction::Status => RekeyMode::Status,
        RekeyAction::ToLegacy => RekeyMode::Rewrite {
            to: AtRestFormat::Compat18,
            dry_run: false,
        },
        RekeyAction::Run | RekeyAction::DryRun => RekeyMode::Rewrite {
            to: match config.auth.at_rest_format {
                AtRestFormat::EnvelopeOnly => AtRestFormat::EnvelopeOnly,
                _ => AtRestFormat::Envelope,
            },
            dry_run: command.action == RekeyAction::DryRun,
        },
    };
    let rekey = SurrealRekey::new(db, config.rekey_keys());
    let mut reports = Vec::new();
    let mut error = None;
    for table in rekey_tables() {
        if command.table.is_some_and(|only| only != table) {
            continue;
        }
        match rekey.table(table, mode).await {
            Ok(report) => reports.push(report),
            Err(e) => {
                error = Some((table, e));
                break;
            }
        }
    }

    // The counts are for a program to read, so everything else goes to stderr.
    match command.action {
        RekeyAction::Status => print!("{}", status_text(&reports)),
        action => print!("{}", run_text(&reports, action)),
    }
    if command.action == RekeyAction::DryRun
        && check_format(RekeyAction::Run, config.auth.at_rest_format).is_err()
    {
        eprintln!("note: a run is refused until {AT_REST_FORMAT_VAR} is envelope or envelope_only");
    }
    let failures = failures_text(&reports);
    eprint!("{failures}");
    if reports.iter().any(|report| report.refused_legacy > 0) {
        eprintln!(
            "note: with {AT_REST_FORMAT_VAR}=envelope_only the servers and rekey refuse the 1.8 \
             form, because a value of that form can have been copied there from another row or a \
             backup. If these values are genuine leftovers, set {AT_REST_FORMAT_VAR}=envelope on every \
             replica, run rekey, and set envelope_only again. Under envelope, rekey accepts \
             whatever value of the 1.8 form is stored at that moment."
        );
    }
    if let Some((table, e)) = error {
        eprintln!(
            "stopped at table {table}: {e}\nWhat was written before stays and is valid. \
             Run the command again."
        );
        return FAILED;
    }
    let overtaken: u64 = reports.iter().map(|report| report.overtaken).sum();
    if overtaken > 0 {
        eprintln!(
            "not finished: {overtaken} rows changed each time rekey came to them and were left \
             as they are. Run the command again."
        );
    }
    match (failures.is_empty(), overtaken) {
        (false, _) => FAILED,
        (true, 0) => DONE,
        (true, _) => INCOMPLETE,
    }
}

/// `--status`: one header line, then a line per table.
///
/// `infra/axiam-tech-vm/host/axiam-tech-data` reads it, so its shape is part of
/// the command.
#[must_use]
pub fn status_text(reports: &[RekeyReport]) -> String {
    let mut out = format!(
        "{:<20} {:>9} {:>9} {:>9}\n",
        "table", "current", "other", "legacy"
    );
    for report in reports {
        writeln!(
            out,
            "{:<20} {:>9} {:>9} {:>9}",
            report.table, report.current, report.other, report.legacy
        )
        .expect("writing to a String");
    }
    out
}

/// What a run did to each table, or a dry run would do.
fn run_text(reports: &[RekeyReport], action: RekeyAction) -> String {
    let done = match action {
        RekeyAction::DryRun => "values to rewrite",
        _ => "values rewritten",
    };
    let mut out = String::new();
    for report in reports {
        if report.expires {
            writeln!(out, "{}: left alone, it expires", report.table)
        } else if report.overtaken > 0 {
            writeln!(
                out,
                "{}: {} {done}, {} rows changed meanwhile and were skipped (run rekey again)",
                report.table, report.rewritten, report.overtaken
            )
        } else {
            writeln!(out, "{}: {} {done}", report.table, report.rewritten)
        }
        .expect("writing to a String");
    }
    out
}

/// The rows that were not done, or only in part. Names rows and columns, never
/// values.
fn failures_text(reports: &[RekeyReport]) -> String {
    let mut out = String::new();
    for report in reports {
        for failure in &report.failures {
            writeln!(
                out,
                "failed: {} {}: {}",
                report.table, failure.id, failure.reason
            )
            .expect("writing to a String");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn reports(rows: &[(&'static str, u64, u64, u64)]) -> Vec<RekeyReport> {
        rows.iter()
            .map(|&(table, current, other, legacy)| RekeyReport {
                table,
                current,
                other,
                legacy,
                ..Default::default()
            })
            .collect()
    }

    /// The function of the VM script, run on what the command prints.
    fn remaining(form: &str, status: &str) -> Result<(), String> {
        use std::io::Write as _;
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../infra/axiam-tech-vm/host/axiam-tech-data"
        );
        let mut child = Command::new("bash")
            .arg("-c")
            .arg("eval \"$(sed -n '/^remaining() {/,/^}/p' \"$1\")\"; remaining \"$2\"")
            .args(["bash", script, form])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("bash");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(status.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8(out.stderr).unwrap())
        }
    }

    /// `./run.sh upgrade --encrypt-new-format` and its way back decide by this.
    #[test]
    fn the_vm_script_reads_the_status() {
        let new = status_text(&reports(&[
            ("user", 1_234_567_890, 0, 0),
            ("webauthn_credential", 3, 0, 0),
            ("export_job", 0, 1, 2),
            ("ciba_request", 0, 0, 1),
        ]));
        assert_eq!(remaining("new", &new), Ok(()));
        let error = remaining("old", &new).unwrap_err();
        assert!(error.contains("user: 1234567890"), "{error}");
        assert!(error.contains("webauthn_credential: 3"), "{error}");
        assert!(!error.contains("export_job"), "{error}");

        let old = status_text(&reports(&[("user", 0, 0, 7), ("webhook", 0, 0, 0)]));
        assert_eq!(remaining("old", &old), Ok(()));
        assert!(remaining("new", &old).unwrap_err().contains("user: 7"));

        let other = status_text(&reports(&[("webhook", 0, 2, 0)]));
        for form in ["new", "old"] {
            let error = remaining(form, &other).unwrap_err();
            assert!(error.contains("webhook: 2"), "{error}");
        }
        assert!(
            remaining("new", "").is_err(),
            "no output is not `none left`"
        );
    }

    /// Every table the command counts, as a set-up with values in all of them
    /// prints it.
    #[test]
    fn the_vm_script_sees_every_table() {
        let tables = rekey_tables();
        let rows: Vec<_> = tables.iter().map(|table| (*table, 0, 0, 1)).collect();
        let error = remaining("new", &status_text(&reports(&rows))).unwrap_err();
        for table in tables {
            let expires = ["export_job", "ciba_request"].contains(&table);
            assert_eq!(error.contains(&format!("{table}: 1")), !expires, "{table}");
        }
    }

    #[test]
    fn each_direction_needs_its_format() {
        use AtRestFormat::{Compat18, Envelope, EnvelopeOnly};
        for format in [Compat18, Envelope, EnvelopeOnly] {
            let allowed = |action| check_format(action, format).is_ok();
            assert_eq!(allowed(RekeyAction::Run), format != Compat18);
            assert_eq!(allowed(RekeyAction::ToLegacy), format == Compat18);
            assert!(allowed(RekeyAction::Status));
            assert!(allowed(RekeyAction::DryRun));
        }
    }
}
