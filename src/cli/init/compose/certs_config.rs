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
//! `certs` renews with. Before that mount exists `mail` can write data_dir,
//! so the directory and the file are opened without following a link, and
//! every later step goes through the descriptor of the directory.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;
use toml_edit::DocumentMut;

use crate::config::sealed::{self, SlotKind};
use crate::domain::state::DomainsFile;

/// The top-level keys and tables copied from the configuration of `mail`:
/// the ones `serve --role certs` reads. Everything else stays out.
const KEPT: [&str; 9] = [
	"hostname",
	"data_dir",
	"domains",
	"domain_aliases",
	"log_format",
	"privileges",
	"tls_hybrid_key_exchange",
	"acme",
	"dns",
];

/// The keys every configuration needs, which the container cannot start
/// without.
const REQUIRED: [&str; 2] = ["hostname", "data_dir"];

/// What the file says about itself.
const HEADER: &str = "# Written by epistle for the certificates container; `epistle stack update` writes it again.\n# It carries the [acme] and [dns] sections and the names the container needs, nothing else.\n\n";

/// The name of the file inside [`dir`].
const NAME: &str = "mail.toml";

/// The directory `certs` mounts read-only in place of the configuration
/// directory of `mail`.
pub(crate) fn dir(data_dir: &Path) -> PathBuf {
	data_dir.join("certs-config")
}

/// The configuration file `certs` is started with.
pub(crate) fn file(data_dir: &Path) -> PathBuf {
	dir(data_dir).join(NAME)
}

/// The minimal configuration for `certs`, made from the text of the
/// configuration `mail` serves. When the domain state file exists, the names
/// and aliases it hosts replace the ones the text lists, as the overlay does
/// in `mail`: the container mounts no state file of its own. `Err` says what
/// the text lacks, or which path the container could not mount.
pub(crate) fn render(source: &str, state: Option<&DomainsFile>) -> Result<String, String> {
	let parsed: DocumentMut = source
		.parse()
		.map_err(|error| format!("the configuration is not valid TOML: {error}"))?;
	for (zone, key, path) in dns_files(source) {
		if let Some(problem) = relative(&zone, key, Path::new(&path)) {
			return Err(problem);
		}
	}
	let mut minimal = DocumentMut::new();
	for key in KEPT {
		if let Some(item) = parsed.as_table().get(key) {
			minimal.as_table_mut().insert(key, item.clone());
		}
	}
	if let Some(state) = state {
		minimal
			.as_table_mut()
			.insert("domains", toml_edit::value(hosted_names(state)));
		minimal.as_table_mut().insert(
			"domain_aliases",
			toml_edit::Item::Table(hosted_aliases(state)),
		);
	}
	drop_unhosted_acme_names(&mut minimal);
	for key in REQUIRED {
		if !minimal.as_table().contains_key(key) {
			return Err(format!(
				"the configuration has no `{key}`, which the certificates container needs"
			));
		}
	}
	Ok(format!("{HEADER}{minimal}"))
}

/// Drop the `[acme] domains` names under a domain the container no longer
/// hosts, as the merge of `init` does. A name stays when it is the host name,
/// a hosted domain or a public name of one: the test `validate_acme` applies,
/// so a name left over from a removed domain does not stop the container from
/// loading its configuration.
fn drop_unhosted_acme_names(minimal: &mut DocumentMut) {
	let hostname = minimal
		.as_table()
		.get("hostname")
		.and_then(|item| item.as_str())
		.unwrap_or_default()
		.to_string();
	let domains: Vec<String> = minimal
		.as_table()
		.get("domains")
		.and_then(|item| item.as_array())
		.into_iter()
		.flatten()
		.filter_map(|value| value.as_str())
		.map(str::to_string)
		.collect();
	let Some(names) = minimal
		.as_table_mut()
		.get_mut("acme")
		.and_then(|item| item.as_table_like_mut())
		.and_then(|acme| acme.get_mut("domains"))
		.and_then(|item| item.as_array_mut())
	else {
		return;
	};
	names.retain(|name| {
		name.as_str().is_none_or(|name| {
			name.eq_ignore_ascii_case(&hostname)
				|| domains
					.iter()
					.any(|domain| domain.eq_ignore_ascii_case(name))
				|| crate::dns::names::is_public_name(name, &domains)
		})
	});
}

/// The names the state file hosts, as the `domains` list of the configuration.
fn hosted_names(state: &DomainsFile) -> toml_edit::Array {
	state.names().into_iter().collect()
}

/// The aliases the state file holds, as the `domain_aliases` table.
fn hosted_aliases(state: &DomainsFile) -> toml_edit::Table {
	let mut table = toml_edit::Table::new();
	for (alias, target) in &state.aliases {
		table.insert(alias, toml_edit::value(target.as_str()));
	}
	table
}

/// What the container cannot mount: a provider file written as a relative
/// path. The compose file binds each file at the path it has on the host, so
/// a relative one would be a relative mount target, and the provider opens it
/// against the working directory, not against the configuration.
fn relative(zone: &str, key: &str, path: &Path) -> Option<String> {
	(!path.is_absolute()).then(|| {
		format!(
			"[dns] zone {zone}: {key} \"{}\" is not an absolute path; the certificates \
			 container mounts the file at the same path it has on the host, so write it as an \
			 absolute path",
			path.display()
		)
	})
}

/// Every `token_file` and `credentials_file` of the `[dns]` table or the
/// `[[dns]]` list in `source`, as (zone, key, path).
fn dns_files(source: &str) -> Vec<(String, &'static str, String)> {
	let Ok(value) = toml::from_str::<toml::Value>(source) else {
		return Vec::new();
	};
	let entries: Vec<&toml::Value> = match value.get("dns") {
		Some(list) if list.is_array() => list.as_array().into_iter().flatten().collect(),
		Some(table) => vec![table],
		None => Vec::new(),
	};
	let mut files = Vec::new();
	for entry in entries {
		let zone = entry
			.get("zone")
			.and_then(toml::Value::as_str)
			.unwrap_or("?");
		for key in ["token_file", "credentials_file"] {
			if let Some(path) = entry.get(key).and_then(toml::Value::as_str) {
				files.push((zone.to_string(), key, path.to_string()));
			}
		}
	}
	files
}

/// Whether a `[dns]` entry of `text` carries a credential inline.
fn inline_credential(text: &str) -> bool {
	let Ok(value) = toml::from_str::<toml::Value>(text) else {
		return false;
	};
	let entries: Vec<&toml::Value> = match value.get("dns") {
		Some(list) if list.is_array() => list.as_array().into_iter().flatten().collect(),
		Some(table) => vec![table],
		None => Vec::new(),
	};
	entries.iter().any(|entry| {
		["token", "secret_key", "consumer_key"]
			.iter()
			.any(|key| entry.get(key).is_some())
	})
}

/// The paths of the provider files of an installed configuration, checked
/// before the stack is touched: the compose file mounts each at the path it
/// has on the host.
pub(crate) fn check_paths(config: &crate::config::Config) -> Result<(), String> {
	for dns in config.dns.iter() {
		for (key, path) in [
			("token_file", dns.token_file.as_deref()),
			("credentials_file", dns.credentials_file.as_deref()),
		] {
			if let Some(path) = path
				&& let Some(problem) = relative(&dns.zone, key, path)
			{
				return Err(problem);
			}
		}
	}
	Ok(())
}

/// Open `path` as a directory without following a link: a symlink or a file
/// in its place is an error, and a missing directory is `None`.
fn open_dir(path: &Path) -> Result<Option<fs::File>, String> {
	let mut options = fs::OpenOptions::new();
	options
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
	match options.open(path) {
		Ok(handle) => Ok(Some(handle)),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(format!(
			"{} is not a directory of its own ({error}); a link or a file is there, and the \
			 certificates container binds it, so remove it and run this again",
			path.display()
		)),
	}
}

/// The directory of the file, created `0700` when missing and opened without
/// following a link. Everything after this goes through the descriptor, so a
/// directory swapped in later for a link is not followed.
fn ensure_dir(data_dir: &Path) -> Result<fs::File, String> {
	let folder = dir(data_dir);
	if let Some(handle) = open_dir(&folder)? {
		return Ok(handle);
	}
	fs::create_dir_all(data_dir)
		.map_err(|error| format!("cannot create {}: {error}", data_dir.display()))?;
	fs::DirBuilder::new()
		.mode(0o700)
		.create(&folder)
		.map_err(|error| format!("cannot create {}: {error}", folder.display()))?;
	open_dir(&folder)?.ok_or_else(|| format!("{} vanished", folder.display()))
}

/// The path of the directory behind an open descriptor: names under it are
/// resolved inside that directory, whatever the path it was opened by now
/// names.
fn through(handle: &fs::File) -> PathBuf {
	PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}

/// The bytes of the file, `None` when there is none. A link, a fifo or a file
/// with another name is an error: it is read without following and without
/// waiting.
fn read_inside(handle: &fs::File, data_dir: &Path) -> Result<Option<Vec<u8>>, String> {
	crate::storage::unshared::read_unshared(&through(handle).join(NAME)).map_err(|error| {
		format!(
			"{} is not a regular file with one name ({error}); remove it and run this again",
			file(data_dir).display()
		)
	})
}

/// The file as it is now. `None` when there is none.
#[cfg(test)]
pub(crate) fn read(data_dir: &Path) -> Result<Option<Vec<u8>>, String> {
	match open_dir(&dir(data_dir))? {
		Some(handle) => read_inside(&handle, data_dir),
		None => Ok(None),
	}
}

/// The first DNS credential of `text` that is sealed, inline or in its file.
fn sealed_dns(text: &str) -> Option<String> {
	let mut document = text.parse::<DocumentMut>().ok()?;
	let mut found = None;
	sealed::visit(&mut document, &mut |slot, value| {
		if found.is_some() || !slot.name.starts_with("dns") {
			return;
		}
		let Some(text) = value.as_str() else {
			return;
		};
		// A `${VAR}` stands for what loading reads in its place.
		let expanded = sealed::expanded(text);
		let text = expanded.as_deref().unwrap_or(text);
		let held = match slot.kind {
			SlotKind::Value => sealed::is_sealed(text),
			SlotKind::File => sealed::read_bounded(Path::new(text))
				.is_ok_and(|content| sealed::is_sealed(content.trim())),
		};
		if held {
			found = Some(slot.name.to_string());
		}
	});
	found
}

/// Write the file for the configuration at `mail_config`, owner-only, in a
/// directory only the service account can enter. `Ok(None)` when the file is
/// already what it would be; otherwise the line to tell the operator.
///
/// Nothing here follows a link: `mail` could write data_dir before the split
/// mounted this directory read-only, so a link left in its place must be an
/// error and not a way to write somewhere else. The modes are set again on
/// every call, so a directory or file made with wider ones is repaired even
/// when its bytes are right.
pub(crate) fn write(data_dir: &Path, mail_config: &Path) -> Result<Option<String>, String> {
	let source = crate::cli::regular::read::read_to_string(mail_config)
		.map_err(|error| format!("cannot read {}: {error}", mail_config.display()))?;
	if let Some(setting) = sealed_dns(&source) {
		return Err(format!(
			"{setting} is sealed, and the certificates container has no storage key to open it: \
			 run `epistle secret unseal` first"
		));
	}
	let state_path = crate::domain::state::path(data_dir);
	let state = DomainsFile::read(&state_path)
		.map_err(|error| format!("cannot read {}: {error}", state_path.display()))?;
	let text = render(&source, state.as_ref())?;
	let handle = ensure_dir(data_dir)?;
	handle
		.set_permissions(fs::Permissions::from_mode(0o700))
		.map_err(|error| format!("cannot restrict {}: {error}", dir(data_dir).display()))?;
	let inside = through(&handle).join(NAME);
	let path = file(data_dir);
	if read_inside(&handle, data_dir)?.as_deref() == Some(text.as_bytes()) {
		restrict_file(&inside, &path)?;
		return Ok(None);
	}
	crate::storage::write_secret(&inside, text.as_bytes())
		.map_err(|error| format!("cannot write {}: {error}", path.display()))?;
	let mut line = format!("wrote {}", path.display());
	if inline_credential(&text) {
		line.push_str(
			"; a [dns] entry carries its credential inline, so it is in this file too: move it \
			 to token_file or token_env",
		);
	}
	Ok(Some(line))
}

/// Set the file `0600` through a descriptor opened without following a link.
fn restrict_file(inside: &Path, path: &Path) -> Result<(), String> {
	let mut options = fs::OpenOptions::new();
	options
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
	let handle = options
		.open(inside)
		.map_err(|error| format!("cannot open {}: {error}", path.display()))?;
	handle
		.set_permissions(fs::Permissions::from_mode(0o600))
		.map_err(|error| format!("cannot restrict {}: {error}", path.display()))
}

/// Delete the file and its directory: a stack without `certs` has no use for
/// them. `Ok(None)` when there was nothing to delete. A link in the place of
/// the directory or of the file is an error, and what it points to is left
/// alone.
pub(crate) fn remove(data_dir: &Path) -> Result<Option<String>, String> {
	let path = file(data_dir);
	let Some(handle) = open_dir(&dir(data_dir))? else {
		return Ok(None);
	};
	let removed = if read_inside(&handle, data_dir)?.is_some() {
		fs::remove_file(through(&handle).join(NAME))
			.map_err(|error| format!("cannot remove {}: {error}", path.display()))?;
		true
	} else {
		false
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
