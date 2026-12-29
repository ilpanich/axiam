//! Client half of an OPAQUE exchange, driven over stdin and stdout.
//!
//! For shell scripts that must sign in to, or create a user in, a tenant that
//! requires OPAQUE: `conformance/scripts/lib-admin.sh` runs it beside `curl`.
//! It does no networking, and takes the password on stdin so that it never
//! appears in a process list.
//!
//! ```text
//! client login | client register
//!   stdin  line 1  the password
//!   stdout line 1  `ke1`, or `registration_request`
//!   stdin  line 2  the server's `/auth/opaque/{login,register}/start` response, as one line of JSON
//!   stdout line 2  `ke3`, or `registration_record`
//! ```

use std::error::Error;
use std::io::{self, BufRead, Write};

use axiam_opaque::{AxiamKsf, ClientLoginState, ClientRegistrationState};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let password = read_line()?;
    match mode.as_str() {
        "login" => {
            let (state, ke1) = ClientLoginState::start(&password)?;
            let response = exchange(&ke1)?;
            let outcome = state.finish(&password, text(&response, "ke2")?, &ksf(&response)?)?;
            write_line(&outcome.ke3)
        }
        "register" => {
            let (state, request) = ClientRegistrationState::start(&password)?;
            let response = exchange(&request)?;
            let evaluated = text(&response, "registration_response")?;
            let outcome = state.finish(&password, evaluated, &ksf(&response)?)?;
            write_line(&outcome.record)
        }
        _ => Err("usage: client login|register".into()),
    }
}

/// Sends the client's message and reads the server's answer.
fn exchange(message: &str) -> Result<Value> {
    write_line(message)?;
    Ok(serde_json::from_str(&read_line()?)?)
}

/// The cost parameters the server dictated, range-checked by [`AxiamKsf`].
fn ksf(response: &Value) -> Result<AxiamKsf> {
    let number = |name: &str| -> Result<u32> {
        let value = response[name].as_u64().ok_or(format!("no {name}"))?;
        Ok(value.try_into()?)
    };
    Ok(match text(response, "ksf")? {
        "argon2id" => AxiamKsf::argon2id(
            number("memory_kib")?,
            number("iterations")?,
            number("parallelism")?,
        )?,
        "scrypt" => AxiamKsf::scrypt(number("log_n")?.try_into()?, number("r")?, number("p")?)?,
        other => return Err(format!("unknown ksf {other}").into()),
    })
}

fn text<'a>(response: &'a Value, name: &str) -> Result<&'a str> {
    Ok(response[name].as_str().ok_or(format!("no {name}"))?)
}

fn read_line() -> Result<String> {
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Err("unexpected end of input".into());
    }
    Ok(line.trim_end_matches('\n').to_owned())
}

fn write_line(message: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{message}")?;
    Ok(stdout.flush()?)
}
