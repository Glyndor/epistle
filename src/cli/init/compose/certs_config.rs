//! The configuration file the certificates container reads.
//!
//! `certs` used to mount the whole configuration directory of `mail`, and so
//! held every account password hash and the hash of the API token without
//! using any of them. It now reads a file of its own,
//! `<data_dir>/certs-config/mail.toml`, that epistle writes from the
//! configuration `mail` serves and that carries only what the role uses: the
//! host name, the data directory, the domains it renews for, the `[acme]`
//! section, the `[[dns]]` entries and the account it drops to. Nothing else
//! is copied, so a section added to the configuration later does not reach
//! the container unless this list names it.
//!
//! The file is written under the lock that guards the generated compose
//! file, by every command that writes that file, and `mail` mounts its
//! directory read-only, so the process that takes SMTP cannot change what
//! `certs` renews with.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use toml_edit::DocumentMut;

/// The top-level keys and tables copied from the configuration of `mail`:
/// the ones `serve --role certs` reads. Everything else stays out.
const KEPT: [&str; 8] = [
	"hostname",
	"data_dir",
	"domains",
	"domain_aliases",
	"log_format",
	"privileges",
	"acme",
	"dns",
];

/// The keys every configuration needs, which the container cannot start
/// without.
const REQUIRED: [&str; 2] = ["hostname", "data_dir"];

/// What the file says about itself.
const HEADER: &str = "# Written by epistle for the certificates container; `epistle stack update` writes it again.\n# It carries the [acme] and [dns] sections and the names the container needs, nothing else.\n\n";

/// The directory `certs` mounts read-only in place of the configuration
/// directory of `mail`.
pub(crate) fn dir(data_dir: &Path) -> PathBuf {
	data_dir.join("certs-config")
}

/// The configuration file `certs` is started with.
pub(crate) fn file(data_dir: &Path) -> PathBuf {
	dir(data_dir).join("mail.toml")
}

/// The minimal configuration for `certs`, made from the text of the
/// configuration `mail` serves. `Err` says what the text lacks.
pub(crate) fn render(source: &str) -> Result<String, String> {
	let parsed: DocumentMut = source
		.parse()
		.map_err(|error| format!("the configuration is not valid TOML: {error}"))?;
	let mut minimal = DocumentMut::new();
	for key in KEPT {
		if let Some(item) = parsed.as_table().get(key) {
			minimal.as_table_mut().insert(key, item.clone());
		}
	}
	for key in REQUIRED {
		if !minimal.as_table().contains_key(key) {
			return Err(format!(
				"the configuration has no `{key}`, which the certificates container needs"
			));
		}
	}
	Ok(format!("{HEADER}{minimal}"))
}

/// Write the file for the configuration at `mail_config`, owner-only, in a
/// directory only the service account can enter. `Ok(None)` when the file is
/// already what it would be; otherwise the line to tell the operator.
pub(crate) fn write(data_dir: &Path, mail_config: &Path) -> Result<Option<String>, String> {
	let source = crate::cli::regular::read::read_to_string(mail_config)
		.map_err(|error| format!("cannot read {}: {error}", mail_config.display()))?;
	let text = render(&source)?;
	let path = file(data_dir);
	if crate::cli::regular::read::read_to_string(&path).is_ok_and(|current| current == text) {
		return Ok(None);
	}
	let folder = dir(data_dir);
	fs::create_dir_all(&folder)
		.map_err(|error| format!("cannot create {}: {error}", folder.display()))?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))
			.map_err(|error| format!("cannot restrict {}: {error}", folder.display()))?;
	}
	crate::storage::write_secret(&path, text.as_bytes())
		.map_err(|error| format!("cannot write {}: {error}", path.display()))?;
	Ok(Some(format!("wrote {}", path.display())))
}

/// Delete the file and its directory: a stack without `certs` has no use for
/// them. `Ok(None)` when there was nothing to delete.
pub(crate) fn remove(data_dir: &Path) -> Result<Option<String>, String> {
	let path = file(data_dir);
	let removed = match fs::remove_file(&path) {
		Ok(()) => true,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
		Err(error) => return Err(format!("cannot remove {}: {error}", path.display())),
	};
	// The directory goes when it is empty; one that holds anything else was
	// not made by this module and stays.
	let _ = fs::remove_dir(dir(data_dir));
	Ok(removed.then(|| format!("removed {}", path.display())))
}

/// The configuration path `mail` serves in the compose file `text`, when
/// that file runs the certificates container: the file `certs` needs exists
/// exactly when this answers `Some`.
pub(crate) fn mail_config_if_split(text: &str) -> Result<Option<PathBuf>, String> {
	let document: Value = serde_json::from_str(text)
		.map_err(|error| format!("compose.yaml is not the JSON epistle init writes: {error}"))?;
	if !document["services"]
		.get("certs")
		.is_some_and(Value::is_object)
	{
		return Ok(None);
	}
	let mail = document["services"]
		.get("mail")
		.filter(|mail| mail.is_object())
		.ok_or("compose.yaml has no `mail` service, so epistle init did not write it")?;
	crate::cli::init::regenerate::served_config(mail).map(Some)
}

/// After the configuration `mail` serves changed: write the file again when
/// the stack runs `certs`, and do nothing when it does not.
pub(crate) fn refresh(data_dir: &Path, mail_config: &Path) -> Result<Option<String>, String> {
	let compose = crate::cli::init::compose_file_path(data_dir);
	if crate::cli::stack::certs::runs_certs(&compose)? {
		write(data_dir, mail_config)
	} else {
		Ok(None)
	}
}

#[cfg(test)]
mod tests;
