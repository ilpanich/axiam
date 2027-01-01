//! Bounds on what one request may cost, shared by every door (P-1). Lengths
//! are counted in bytes of UTF-8.

use crate::error::{AxiamError, AxiamResult};

/// The longest permission action or scope name, asked about or stored.
pub const MAX_ACTION_OR_SCOPE_BYTES: usize = 256;

/// How many items one batch check may carry on REST and gRPC. Not a limit of
/// the engine: the network decision asks one item per segment of a site.
pub const MAX_BATCH_CHECK_ITEMS: usize = 100;

/// Longest sign-in name a directory is asked about, and the longest one
/// remembered for a name that has no account.
pub const LOGIN_NAME_MAX_LEN: usize = 256;

/// Refuse an action or scope name above [`MAX_ACTION_OR_SCOPE_BYTES`]. The
/// message names the field and the limit, never the value.
pub fn check_name_len(field: &str, value: &str) -> AxiamResult<()> {
    if value.len() > MAX_ACTION_OR_SCOPE_BYTES {
        return Err(AxiamError::Validation {
            message: format!("{field} must be at most {MAX_ACTION_OR_SCOPE_BYTES} bytes"),
        });
    }
    Ok(())
}
