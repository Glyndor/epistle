//! Merge the desired `Config` with whatever the operator already has
//! on disk, and stage the resulting bytes through a sibling file so a
//! half-written config never lands at its destination. Sister to
//! `src/cli/init/apply/apply_config/mod.rs` because that file was at the per-file line limit
//! once the listener array grew to include imaps, submissions, and
//! the optional `acme` listener; the merge / staging block was the
//! largest self-contained section that could lift out without changing
//! any of the call sites.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::cli::init::apply::ApplyError;
use crate::config::Config;

use super::apply_config::{ExistingConfig, INIT_MANAGED_KEYS, NEW_INSTALL_ONLY, read_config};

/// Merge the desired TOML with whatever is already on disk at
/// `path`. Three outcomes: no file on disk (write the desired one);
/// same shape and content (skip and re-validate, in case the
/// on-disk file would not pass `Config::load`); same shape with
/// different values (rewrite through the staging path).
#[cfg(test)]
pub(crate) fn merge_with_existing(
	path: &Path,
	desired: &str,
	keep_existing_listeners: bool,
) -> Result<super::apply_config::ConfigWrite, ApplyError> {
	let existing = read_config(path)?;
	merge_with_read_config(path, desired, keep_existing_listeners, existing.as_ref())
}

/// Merge and validate the bytes captured from the verified descriptor.
pub(crate) fn merge_with_read_config(
	path: &Path,
	desired: &str,
	keep_existing_listeners: bool,
	existing: Option<&ExistingConfig>,
) -> Result<super::apply_config::ConfigWrite, ApplyError> {
	let mut desired_value: toml::Value = toml::from_str(desired).map_err(|error| {
		let place = crate::storage::unparsable::toml_place(desired, &error);
		ApplyError::ConfigEncode(crate::storage::unparsable::unparsable("mail.toml", place))
	})?;
	match existing {
		Some(opened) => {
			without_new_install_defaults(&mut desired_value);
			let existing = &opened.text;
			let existing_value: toml::Value = parsed(existing).map_err(|e| {
				ApplyError::ConfigRead(path.to_path_buf(), std::io::Error::other(e.to_string()))
			})?;
			if existing_value.get("dns").is_some_and(toml::Value::is_array)
				&& desired_value.get("dns").is_some()
			{
				eprintln!(
					"warning: {} has a list of [[dns]] tables; init keeps it and ignores the dns answers",
					path.display()
				);
			}
			let merged = reconcile(existing_value, desired_value, keep_existing_listeners);
			if merged == parsed(existing)? {
				if let Err(error) = opened.validate(path) {
					return Err(ApplyError::ConfigInvalid(format!(
						"existing config at {} would be left untouched but is invalid: {}",
						path.display(),
						error
					)));
				}
				Ok(super::apply_config::ConfigWrite::Identical)
			} else {
				write_config_value(path, &merged)?;
				Ok(super::apply_config::ConfigWrite::Updated)
			}
		}
		None => {
			write_validated_config(path, desired)?;
			Ok(super::apply_config::ConfigWrite::Wrote)
		}
	}
}

/// Drop what `init` writes only into a new configuration, so merging into
/// an existing one leaves those settings as the operator has them.
pub(super) fn without_new_install_defaults(desired: &mut toml::Value) {
	let Some(root) = desired.as_table_mut() else {
		return;
	};
	for (table, key) in NEW_INSTALL_ONLY {
		match key {
			None => {
				root.remove(*table);
			}
			Some(key) => {
				if let Some(section) = root.get_mut(*table).and_then(toml::Value::as_table_mut) {
					section.remove(*key);
				}
			}
		}
	}
}

/// The sections `init` writes and the operator also sets. The operator's
/// values in them survive a re-run, see `keep_operator_values`.
const OPERATOR_SECTIONS: &[&str] = &["tls", "dkim", "acme"];

/// The lists `init` adds names to: the operator's entries stay, and the names
/// `init` asks for that the operator lacks are appended. `[acme] domains` also
/// loses the names of a domain the configuration no longer hosts, see
/// `drop_unhosted_acme_names`.
const GROWN_LISTS: &[&str] = &["domains"];

/// The key files `init` writes under `<data_dir>/keys`, by the section and the
/// key that hold them. The names match the ones `apply_keys` creates.
const INIT_KEY_FILES: &[(&str, &str, &str)] = &[
	("tls", "cert_file", "cert.pem"),
	("tls", "key_file", "key.pem"),
	("dkim", "key_file", "s1.pem"),
	("dkim", "rsa_key_file", "s2.pem"),
];

/// Reconcile a desired TOML value with an existing one. Every key
/// listed in `INIT_MANAGED_KEYS` is removed from the root table of
/// the existing value (so the desired config can drop a previously
/// managed entry that the operator no longer wants) and replaced
/// from the desired value when present there. Keys not in that list
/// are preserved as the operator added them. The removal applies
/// at the root only: a nested operator table that happens to carry
/// a key whose name matches a managed key is preserved verbatim,
/// because `init` does not own the contents of nested tables.
///
/// The `[tls]`, `[dkim]` and `[acme]` sections are merged per key
/// (`keep_operator_values`): a key the operator set keeps its value even
/// when it differs from what `init` would write. A key file `init` wrote
/// under the old `data_dir` moves with a changed `data_dir`
/// (`forget_moved_key_files`).
///
/// When `keep_existing_listeners` is `true`, the `listeners` key is
/// skipped on both sides: the existing array survives untouched and
/// the desired one is dropped. The flag is set only when the
/// existing config already carries a non-empty `listeners` array on
/// disk.
///
/// Tables are reconciled recursively for keys the operator and
/// `init` both write; arrays are replaced wholesale because listeners
/// and the dns section are managed as a whole by `init`.
pub(crate) fn reconcile(
	existing: toml::Value,
	desired: toml::Value,
	keep_existing_listeners: bool,
) -> toml::Value {
	use toml::Value;
	match (existing, desired) {
		(Value::Table(mut existing_table), Value::Table(desired_table)) => {
			// `init` writes one `[dns]` table. A list of `[[dns]]` tables is
			// what an operator built with `dns provider set --zone`, one
			// credential per zone; replacing it would drop every zone but one.
			let keep_dns_list = existing_table
				.get("dns")
				.is_some_and(|dns| matches!(dns, Value::Array(_)));
			// The per-domain keys are the operator's, not `init`'s: replacing
			// `[dkim]` must not send a domain back to the default key.
			let own_keys = existing_table
				.get("dkim")
				.and_then(|dkim| dkim.get("domain"))
				.cloned();
			let old_keys_dir = existing_table
				.get("data_dir")
				.and_then(Value::as_str)
				.map(|dir| Path::new(dir).join("keys"));
			let operator_sections: Vec<(&str, Value)> = OPERATOR_SECTIONS
				.iter()
				.filter_map(|name| {
					let mut section = existing_table.get(*name)?.clone();
					if let Some(keys_dir) = &old_keys_dir {
						forget_moved_key_files(
							&mut section,
							name,
							keys_dir,
							desired_table.get(*name),
						);
					}
					// The `[[dkim.domain]]` entries are filtered by `keep_own_keys`.
					if *name == "dkim"
						&& let Value::Table(table) = &mut section
					{
						table.remove("domain");
					}
					Some((*name, section))
				})
				.collect();
			for key in INIT_MANAGED_KEYS {
				if *key == "listeners" && keep_existing_listeners {
					continue;
				}
				if *key == "dns" && keep_dns_list {
					continue;
				}
				existing_table.remove(*key);
			}
			if !desired_table.contains_key("database")
				&& existing_table
					.get("database")
					.and_then(|db| db.get("url"))
					.and_then(Value::as_str)
					== Some(super::apply_config::STACK_DATABASE_URL)
			{
				existing_table.remove("database");
			}
			for (key, value) in desired_table {
				if key == "listeners" && keep_existing_listeners {
					continue;
				}
				if key == "dns" && keep_dns_list {
					continue;
				}
				let new = match existing_table.remove(&key) {
					Some(existing_inner) => reconcile_inner(existing_inner, value),
					None => value,
				};
				existing_table.insert(key, new);
			}
			for (name, operator) in operator_sections {
				let init = existing_table.remove(name);
				let mut merged = keep_operator_values(operator, init);
				if name == "acme" {
					drop_unhosted_acme_names(&mut merged, &existing_table);
				}
				existing_table.insert(name.to_string(), merged);
			}
			if let Some(own_keys) = own_keys {
				keep_own_keys(&mut existing_table, own_keys);
			}
			Value::Table(existing_table)
		}
		(_, desired) => desired,
	}
}

/// Put the `[[dkim.domain]]` entries the operator had back into the merged
/// `[dkim]`, those whose domain is still hosted (in `domains` or
/// `domain_aliases`): an entry for a domain `init` just dropped would stop the
/// configuration from loading. A `[dkim]` that came with entries of its own is
/// left as it is.
fn keep_own_keys(merged: &mut toml::map::Map<String, toml::Value>, own_keys: toml::Value) {
	let hosted = |name: &str| {
		let listed = |value: Option<&toml::Value>| {
			value
				.and_then(toml::Value::as_array)
				.is_some_and(|domains| {
					domains
						.iter()
						.filter_map(toml::Value::as_str)
						.any(|domain| domain.eq_ignore_ascii_case(name))
				})
		};
		let aliased = merged
			.get("domain_aliases")
			.and_then(toml::Value::as_table)
			.is_some_and(|aliases| aliases.keys().any(|alias| alias.eq_ignore_ascii_case(name)));
		listed(merged.get("domains")) || aliased
	};
	let kept: Vec<toml::Value> = own_keys
		.as_array()
		.into_iter()
		.flatten()
		.filter(|entry| {
			entry
				.get("name")
				.and_then(toml::Value::as_str)
				.is_some_and(hosted)
		})
		.cloned()
		.collect();
	if kept.is_empty() {
		return;
	}
	if let Some(dkim) = merged.get_mut("dkim").and_then(toml::Value::as_table_mut)
		&& !dkim.contains_key("domain")
	{
		dkim.insert("domain".to_string(), toml::Value::Array(kept));
	}
}

/// Merge one of the `OPERATOR_SECTIONS` the operator copy `operator` with
/// the section `init` gives it (`init` is `None` when the desired config
/// leaves the section out). A key the operator has keeps the operator's
/// value, even when it differs from the path `init` would write. A key only
/// `init` writes is added, and a key only the operator has is kept. A list
/// in `GROWN_LISTS` keeps the operator's entries and gains the names `init`
/// asks for that it lacks.
fn keep_operator_values(operator: toml::Value, init: Option<toml::Value>) -> toml::Value {
	use toml::Value;
	match (operator, init) {
		(Value::Table(mut kept), Some(Value::Table(init))) => {
			for (key, value) in init {
				if !kept.contains_key(&key) {
					kept.insert(key, value);
				} else if GROWN_LISTS.contains(&key.as_str())
					&& let (Some(Value::Array(operator_list)), Value::Array(names)) =
						(kept.get_mut(&key), value)
				{
					for name in names {
						if !operator_list.contains(&name) {
							operator_list.push(name);
						}
					}
				}
			}
			Value::Table(kept)
		}
		(operator, _) => operator,
	}
}

/// Take out of the operator's copy of `section` the key files `init` wrote
/// under the old data directory (`keys_dir`), when the desired configuration
/// gives the same key a file of its own. The file moves with `data_dir`. Any
/// other path the operator set stays where it is.
fn forget_moved_key_files(
	section: &mut toml::Value,
	name: &str,
	keys_dir: &Path,
	desired: Option<&toml::Value>,
) {
	let Some(table) = section.as_table_mut() else {
		return;
	};
	for (_, key, file) in INIT_KEY_FILES.iter().filter(|(owner, _, _)| *owner == name) {
		let init_path = keys_dir.join(*file).display().to_string();
		let moves = desired.is_some_and(|init| init.get(*key).is_some());
		if moves && table.get(*key).and_then(toml::Value::as_str) == Some(init_path.as_str()) {
			table.remove(*key);
		}
	}
}

/// Drop the names `[acme] domains` holds for a domain the configuration no
/// longer hosts. A name stays when it is the hostname, a configured domain or
/// a public name of one: the test `validate_acme` applies, so a name left over
/// from a removed domain does not stop the configuration from loading.
fn drop_unhosted_acme_names(acme: &mut toml::Value, root: &toml::map::Map<String, toml::Value>) {
	let domains: Vec<String> = root
		.get("domains")
		.and_then(toml::Value::as_array)
		.into_iter()
		.flatten()
		.filter_map(toml::Value::as_str)
		.map(str::to_string)
		.collect();
	let hostname = root
		.get("hostname")
		.and_then(toml::Value::as_str)
		.unwrap_or_default();
	let Some(names) = acme.get_mut("domains").and_then(toml::Value::as_array_mut) else {
		return;
	};
	names.retain(|name| {
		name.as_str().is_none_or(|name| {
			name.eq_ignore_ascii_case(hostname)
				|| domains
					.iter()
					.any(|domain| domain.eq_ignore_ascii_case(name))
				|| crate::dns::names::is_public_name(name, &domains)
		})
	});
}

/// Recurse into a nested table without applying the managed-key
/// removal. The root table is the only place `init` owns keys by
/// name, so a nested operator table keeps every key it had.
fn reconcile_inner(existing: toml::Value, desired: toml::Value) -> toml::Value {
	use toml::Value;
	match (existing, desired) {
		(Value::Table(mut existing_table), Value::Table(desired_table)) => {
			for (key, value) in desired_table {
				let new = match existing_table.remove(&key) {
					Some(existing_inner) => reconcile_inner(existing_inner, value),
					None => value,
				};
				existing_table.insert(key, new);
			}
			Value::Table(existing_table)
		}
		(_, desired) => desired,
	}
}

fn parsed(text: &str) -> Result<toml::Value, ApplyError> {
	toml::from_str(text).map_err(|error| {
		let place = crate::storage::unparsable::toml_place(text, &error);
		ApplyError::ConfigEncode(crate::storage::unparsable::unparsable("mail.toml", place))
	})
}

/// Discover listeners without validating unrelated settings that the merge
/// may replace, such as an obsolete database password path.
pub(crate) fn existing_operators_listeners(
	path: &Path,
) -> Result<Option<Vec<crate::config::Listener>>, ApplyError> {
	let existing = read_config(path)?;
	listeners_from_existing(path, existing.as_ref())
}

pub(crate) fn listeners_from_existing(
	path: &Path,
	existing: Option<&ExistingConfig>,
) -> Result<Option<Vec<crate::config::Listener>>, ApplyError> {
	let Some(existing) = existing else {
		return Ok(None);
	};
	let text = &existing.text;
	let value: toml::Value = match toml::from_str(text) {
		Ok(value) => value,
		Err(_) => return Ok(None),
	};
	let Some(arr) = value.get("listeners").and_then(|v| v.as_array()) else {
		return Ok(None);
	};
	if arr.is_empty() {
		return Ok(None);
	}
	let mut out = Vec::with_capacity(arr.len());
	for entry in arr {
		let listener: crate::config::Listener = entry.clone().try_into().map_err(|error| {
			ApplyError::ConfigInvalid(format!(
				"existing listener in {} does not parse: {error}",
				path.display()
			))
		})?;
		out.push(listener);
	}
	Ok(Some(out))
}

/// Write `bytes` to `path` after staging them on a sibling file with
/// a unique suffix, validating the candidate through `Config::load`,
/// and atomically renaming onto `path`. The staging filename cannot
/// collide with `config_path` (it always carries a unique suffix)
/// and the staging file is created with `O_EXCL` at mode `0600` from
/// the very first byte, so it never has a wider-mode lifetime. The
/// destination is never touched when the candidate does not validate.
/// A `config_path` that resolves through a symlink is refused with an
/// actionable message; symlinks can be silently replaced in ways the
/// operator does not see, so the run stops before any effect rather
/// than guessing what the operator wanted.
pub(super) fn write_validated_config(path: &Path, bytes: &str) -> Result<(), ApplyError> {
	#[cfg(unix)]
	{
		match fs::symlink_metadata(path) {
			Ok(meta) if meta.file_type().is_symlink() => {
				return Err(ApplyError::ConfigSymlink(path.to_path_buf()));
			}
			Ok(_) => {}
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
			Err(error) => return Err(ApplyError::ConfigRead(path.to_path_buf(), error)),
		}
	}
	let parent = path.parent().ok_or_else(|| {
		ApplyError::ConfigInvalid(format!(
			"config_path {} has no parent directory",
			path.display()
		))
	})?;
	let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
		ApplyError::ConfigInvalid(format!(
			"config_path {} has no usable file name",
			path.display()
		))
	})?;
	let (created, staging) = create_unique_staging(parent, file_name, bytes)?;
	match Config::load(&staging) {
		Ok(_) => {}
		Err(error) => {
			if created {
				let _ = fs::remove_file(&staging);
			}
			return Err(ApplyError::ConfigInvalid(error.to_string()));
		}
	}
	if let Err(error) = fs::rename(&staging, path) {
		if created {
			let _ = fs::remove_file(&staging);
		}
		return Err(ApplyError::ConfigWrite(path.to_path_buf(), error));
	}
	Ok(())
}

/// Create a unique staging file under `parent` derived from
/// `file_name` plus a unique suffix. The file is opened with
/// `O_EXCL` at mode `0600` from the start: a pre-existing file at
/// the chosen name fails creation, so the operator can never lose a
/// sibling at a deterministic staging basename. Returns whether
/// this call created the file (so the caller knows it is safe to
/// clean up on a later error).
fn create_unique_staging(
	parent: &Path,
	file_name: &str,
	bytes: &str,
) -> Result<(bool, PathBuf), ApplyError> {
	create_unique_staging_with(
		parent,
		file_name,
		bytes,
		&mut staging_suffix,
		write_and_sync,
	)
}

/// Same as `create_unique_staging` but the suffix source and the
/// byte-write step are injected so the test can drive a controlled
/// collision sequence and a forced write failure. Production code
/// uses `create_unique_staging` and gets the real suffix source and the
/// `write_all` + `sync_all` step.
pub(super) fn create_unique_staging_with(
	parent: &Path,
	file_name: &str,
	bytes: &str,
	next_suffix: &mut dyn FnMut() -> String,
	write: fn(&mut fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<(bool, PathBuf), ApplyError> {
	let mut opts = fs::OpenOptions::new();
	opts.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		opts.mode(0o600);
	}
	// The suffix must be drawn inside the loop: the previous
	// shape held the suffix constant across all sixteen attempts and
	// the `AlreadyExists` arm could never fire on a different
	// candidate, so the retry loop was inert and a pre-existing
	// sibling at the first candidate name stopped the call.
	for _attempt in 0..16u32 {
		let suffix = next_suffix();
		let staging = parent.join(format!("{file_name}.config.tmp.{suffix}"));
		match opts.open(&staging) {
			Ok(mut file) => {
				// A guard that unlinks the staging file on every
				// error path: a write_all or sync_all failure must
				// not leave the partial file behind, because the
				// file can hold an inline DNS token and the next
				// run would block on its `O_EXCL` blocker. The
				// guard is disarmed just before the success return
				// so the caller's rename can move the staging
				// file onto the destination.
				let guard = StagingGuard {
					path: staging.clone(),
					armed: true,
				};
				if let Err(error) = write(&mut file, bytes.as_bytes()) {
					return Err(ApplyError::ConfigWrite(staging, error));
				}
				guard.disarm();
				return Ok((true, staging));
			}
			Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
			Err(error) => return Err(ApplyError::ConfigWrite(staging, error)),
		}
	}
	Err(ApplyError::ConfigWrite(
		parent.join(format!("{file_name}.config.tmp")),
		std::io::Error::other("could not allocate a unique staging filename after 16 attempts"),
	))
}

fn write_and_sync(file: &mut fs::File, bytes: &[u8]) -> std::io::Result<()> {
	file.write_all(bytes)?;
	file.sync_all()
}

/// RAII handle that removes the staging file on drop unless
/// `disarm` is called. The `O_EXCL` create and the early write_all
/// errors return paths the caller wants surfaced; if any of those
/// arms fires before the rename, the partial file is unlinked
/// instead of left behind as a `0600` token in the operator's
/// directory.
struct StagingGuard {
	path: PathBuf,
	armed: bool,
}

impl StagingGuard {
	fn disarm(mut self) {
		self.armed = false;
	}
}

impl Drop for StagingGuard {
	fn drop(&mut self) {
		if self.armed {
			let _ = fs::remove_file(&self.path);
		}
	}
}

/// The suffix of a staging file: a UUID v7 without hyphens, new on every
/// call, so a retry never lands on the name an earlier attempt or an
/// abandoned run used and the name never repeats from one run to the next.
pub(super) fn staging_suffix() -> String {
	uuid::Uuid::now_v7().simple().to_string()
}

fn write_config_value(path: &Path, value: &toml::Value) -> Result<(), ApplyError> {
	let serialized =
		toml::to_string(value).map_err(|error| ApplyError::ConfigEncode(error.to_string()))?;
	write_validated_config(path, &serialized)
}
