//! The `config` check of a split stack: the configuration file the
//! certificates container starts with names every domain the domain state
//! file hosts. `stack update` writes that file, so a domain added since the
//! last update is missing from it until the next one.

use std::path::Path;

use super::{Item, Level};
use crate::cli::term::sanitize;
use crate::domain::state::DomainsFile;

/// The warning when the stack runs the certificates container and its
/// configuration file does not name a domain of the state file. `None` when
/// the stack does not run that container, when there is no state file, or
/// when the file names every domain it hosts. A compose file, a state file or
/// a certificates file that cannot be read gets a warning of its own, since
/// the check cannot say which domains it names.
pub(super) fn item(data_dir: &Path) -> Option<Item> {
	let state_path = crate::domain::state::path(data_dir);
	let state = DomainsFile::read(&state_path);
	// With no state file there is nothing to compare, whatever the stack runs.
	if matches!(state, Ok(None)) {
		return None;
	}
	let compose = crate::cli::init::compose_file_path(data_dir);
	match crate::cli::stack::certs::runs_certs(&compose) {
		Ok(true) => {}
		Ok(false) => return None,
		Err(reason) => return Some(unchecked(&reason)),
	}
	let state = match state {
		Ok(state) => state?,
		Err(error) => {
			return Some(unchecked(&format!(
				"cannot read {}: {error}",
				state_path.display()
			)));
		}
	};
	let file = crate::cli::init::certs_config::file(data_dir);
	let named = match named_in(&file) {
		Ok(named) => named,
		Err(reason) => return Some(unchecked(&reason)),
	};
	let missing: Vec<String> = state
		.names()
		.into_iter()
		.filter(|name| !named.iter().any(|listed| listed.eq_ignore_ascii_case(name)))
		.collect();
	if missing.is_empty() {
		return None;
	}
	let detail = format!(
		"{} does not name {}; the certificates container does not know these domains until `epistle stack update` writes the file again",
		file.display(),
		sanitize(&missing.join(", "))
	);
	Some(Item::new("certificates configuration", Level::Warn, detail))
}

/// The warning for a file the check cannot read. Nothing is known about the
/// domains such a file names, so none of them is reported as missing.
fn unchecked(reason: &str) -> Item {
	Item::new(
		"certificates configuration",
		Level::Warn,
		format!(
			"{}; the certificates configuration is not checked: if a file cannot be read, run `epistle status` as the account that can read it, or with sudo",
			sanitize(reason)
		),
	)
}

/// The names in the `domains` list of the file at `path`. A file that is
/// missing or not TOML names none. A file that exists and cannot be read is
/// an error, so that it is not taken for one that names nothing.
fn named_in(path: &Path) -> Result<Vec<String>, String> {
	let text = match std::fs::read_to_string(path) {
		Ok(text) => text,
		Err(error)
			if matches!(
				error.kind(),
				std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
			) =>
		{
			return Ok(Vec::new());
		}
		Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
	};
	let Ok(value) = text.parse::<toml::Table>() else {
		return Ok(Vec::new());
	};
	Ok(value
		.get("domains")
		.and_then(toml::Value::as_array)
		.into_iter()
		.flatten()
		.filter_map(toml::Value::as_str)
		.map(str::to_string)
		.collect())
}
