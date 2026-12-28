//! A list-valued setting that an environment variable can carry.

use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum StringList {
    Text(String),
    Entries(Vec<String>),
}

/// For `#[serde(deserialize_with = ...)]`: reads a list separated by commas,
/// as an environment variable gives it, or an array, as a TOML file does.
/// In the string form, entries are trimmed and empty ones ignored.
pub fn comma_separated<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    Ok(match StringList::deserialize(deserializer)? {
        StringList::Text(text) => text
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect(),
        StringList::Entries(entries) => entries,
    })
}
