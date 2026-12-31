//! One walk over the secrets of a configuration, rewriting each value and
//! each secret file. Every file is replaced atomically and on its own, so a
//! run cut short leaves each secret readable, in its old form or its new one.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use toml_edit::Value;

use crate::cli::config_edit::{
	ConfigDocument, announce_swept, preserve_owner, staged_path, sweep_beside,
};
use crate::config::sealed::{self, Slot, SlotKind};
use crate::storage::MessageCrypto;

use super::shared;

/// What a run does to the secrets it finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
	/// Seal what is plain, and seal again what a retired key sealed.
	Seal,
	/// Write what is sealed in the clear.
	Unseal,
}

/// What a run changed, and what it did not and why. Names only.
#[derive(Debug, Default)]
pub(super) struct Outcome {
	pub(super) changed: Vec<String>,
	pub(super) left: Vec<(String, &'static str)>,
	/// The secrets that are, or may be, still sealed under a retired key once
	/// the run is over. Sealing fills it.
	pub(super) retired: Vec<String>,
}

const REFERENCE: &str = "it refers to an environment variable";
const CERTIFICATES: &str = "the certificates container reads it and has no storage key";
const DATABASE: &str = "the database server reads the same file";
const OUTSIDE: &str = "it is outside the directory of the configuration file";
const UNREADABLE: &str = "the file cannot be read";
const LINKED: &str = "the file has other hard links, which would stay in the clear";
const LINKED_RETIRED: &str =
	"the file has other hard links, which would stay sealed under the retired key";

/// The new form of one secret, or why it stays.
enum Next {
	Keep,
	Leave(&'static str),
	Write(String),
}

/// What the walk needs to know to decide about one secret.
struct Run {
	mode: Mode,
	crypto: MessageCrypto,
	/// The stack runs the certificates container.
	split: bool,
	/// The configuration lists a retired key.
	has_retired: bool,
}

/// The most a configuration may hold, the cap the loader reads it under.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// The bytes of the configuration at `path`, following a link. Anything but a
/// regular file of at most [`MAX_CONFIG_BYTES`] bytes is refused, and a fifo
/// is opened without waiting for a writer.
fn read_config(path: &Path) -> Result<Vec<u8>, String> {
	let read = || -> std::io::Result<Vec<u8>> {
		let mut options = fs::OpenOptions::new();
		options.read(true);
		#[cfg(unix)]
		{
			use std::os::unix::fs::OpenOptionsExt;
			options.custom_flags(libc::O_NONBLOCK);
		}
		let file = crate::privdrop::identity::open_with(&options, path)?;
		if !file.metadata()?.is_file() {
			return Err(std::io::Error::other("it is not a regular file"));
		}
		let mut bytes = Vec::new();
		file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
		if bytes.len() as u64 > MAX_CONFIG_BYTES {
			return Err(std::io::Error::other(format!(
				"it is larger than {MAX_CONFIG_BYTES} bytes"
			)));
		}
		Ok(bytes)
	};
	read().map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// The configuration as this run read it.
struct Read<'a> {
	path: &'a Path,
	text: Vec<u8>,
	data_dir: PathBuf,
}

impl Read<'_> {
	/// The configuration lock, once what this run decided on still stands. A
	/// run never waits for a secret file while it holds this lock: it takes a
	/// file first and this after, so no two writers wait for each other.
	fn hold_unchanged(&self, split: bool) -> Result<fs::File, String> {
		let held = crate::cli::service::lock::acquire(self.path)?;
		let now = read_config(self.path)?;
		if now != self.text || super::certificates_split(&self.data_dir) != split {
			return Err("config changed while editing; retry the command".into());
		}
		Ok(held)
	}
}

impl Run {
	/// Whether `text` is sealed under a retired key.
	fn retired(&self, text: &str) -> bool {
		sealed::open(&self.crypto, text).is_some_and(|(_, retired)| retired)
	}

	/// Why `name` is never sealed here, if so.
	fn kept(&self, name: &str) -> Option<&'static str> {
		if self.split && name.starts_with("dns") {
			Some(CERTIFICATES)
		} else if name == "database.password_file" {
			Some(DATABASE)
		} else {
			None
		}
	}

	fn next(&self, name: &str, text: &str) -> Result<Next, String> {
		self.decide(name, text, false)
	}

	/// What to do with the value `text` of `name`. `in_file` marks the
	/// content of a file, which is not an environment template: only an
	/// inline value written in the clear would be read back as a reference.
	fn decide(&self, name: &str, text: &str, in_file: bool) -> Result<Next, String> {
		if sealed::is_sealed(text) {
			let (plain, retired) =
				sealed::open(&self.crypto, text).ok_or_else(|| sealed::unopened(name))?;
			if self.mode == Mode::Unseal {
				// A file is read without the space around its content.
				let read_back = if in_file { plain.trim() } else { &plain };
				if sealed::is_sealed(read_back) || read_back != plain {
					return Err(format!(
						"{name} cannot be represented unchanged in the clear; leave it sealed"
					));
				}
			}
			return Ok(match self.mode {
				Mode::Unseal if !in_file && plain.contains("${") => {
					return Err(format!(
						"{name} contains \"${{\", which would be read as an environment reference \
						 in the clear; write it another way first"
					));
				}
				Mode::Unseal => Next::Write(plain),
				Mode::Seal if retired && name == "database.password_file" => Next::Leave(DATABASE),
				Mode::Seal if retired => Next::Write(sealed::seal(&self.crypto, &plain)?),
				Mode::Seal => Next::Keep,
			});
		}
		if self.mode != Mode::Seal || !sealed::carries_secret(name, text) {
			return Ok(Next::Keep);
		}
		if text.contains("${") {
			return Ok(Next::Leave(REFERENCE));
		}
		if let Some(reason) = self.kept(name) {
			return Ok(Next::Leave(reason));
		}
		Ok(Next::Write(sealed::seal(&self.crypto, text)?))
	}
}

/// Rewrite the secrets of the configuration at `path`.
pub(super) fn rewrite(path: &Path, mode: Mode, dry_run: bool) -> Result<Outcome, String> {
	walk(path, mode, dry_run, None)
}

/// Seal the inline values `init` wrote into the configuration at `path`,
/// leaving those `before`, its earlier text, already held in the clear. The
/// caller holds the configuration lock.
pub(in crate::cli) fn seal_written(path: &Path, before: Option<&str>) -> Result<(), String> {
	let config = crate::config::Config::load(path).map_err(|error| error.to_string())?;
	let at_rest = config
		.storage
		.as_ref()
		.is_some_and(|storage| storage.encrypt_at_rest);
	if !at_rest {
		return Ok(());
	}
	// The value each secret place held in the clear before, keyed by its path
	// (`dns[1].token`), so a place that still holds the same bytes keeps them
	// and a place that now holds a new secret is sealed.
	let mut plain_before: BTreeMap<String, String> = BTreeMap::new();
	if let Some(mut document) = before.and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
	{
		sealed::visit(&mut document, &mut |slot, value| {
			if let Some(text) = value.as_str().filter(|text| !sealed::is_sealed(text)) {
				plain_before.insert(slot.name.to_string(), text.to_string());
			}
		});
	}
	walk(path, Mode::Seal, false, Some(&plain_before)).map(drop)
}

/// `inline_only` leaves the secret files alone, and the values it names; it
/// is what `init` passes, under the lock it already holds.
fn walk(
	path: &Path,
	mode: Mode,
	dry_run: bool,
	inline_only: Option<&BTreeMap<String, String>>,
) -> Result<Outcome, String> {
	let locked = if dry_run || inline_only.is_some() {
		None
	} else {
		Some(crate::cli::service::lock::acquire(path)?)
	};
	// Read before the document: a change between the two reads is then seen.
	let text = read_config(path)?;
	let mut document = ConfigDocument::open(path)?;
	let config = document.config()?;
	let run = Run {
		mode,
		crypto: MessageCrypto::from_full_config(&config).map_err(|error| error.to_string())?,
		split: super::certificates_split(&config.data_dir),
		has_retired: config
			.storage
			.as_ref()
			.is_some_and(|storage| !storage.retired_key_files.is_empty()),
	};
	let mut outcome = Outcome::default();
	let mut files: Vec<(String, String)> = Vec::new();
	let mut failed: Option<String> = None;
	let mut inline = false;
	sealed::visit(
		document.toml_mut(),
		&mut |slot: Slot<'_>, value: &mut Value| {
			let Some(text) = value.as_str().map(str::to_string) else {
				return;
			};
			if slot.kind == SlotKind::File {
				files.push((slot.name.to_string(), text));
				return;
			}
			if inline_only.is_some_and(|skip| skip.get(slot.name) == Some(&text)) {
				return;
			}
			let next = run.next(slot.name, &text);
			// A reference is followed to the value loading would open.
			if mode == Mode::Seal
				&& !matches!(next, Ok(Next::Write(_)))
				&& sealed::expanded(&text).is_ok_and(|value| run.retired(&value))
			{
				outcome.retired.push(slot.name.to_string());
			}
			match next {
				Ok(Next::Keep) => {}
				Ok(Next::Leave(reason)) => outcome.left.push((slot.name.to_string(), reason)),
				Ok(Next::Write(next)) => {
					sealed::replace(value, next);
					outcome.changed.push(slot.name.to_string());
					inline = true;
				}
				Err(error) => failed = Some(error),
			}
		},
	);
	if let Some(error) = failed {
		return Err(error);
	}
	// Checked before any file is written, so a run leaves no configuration the
	// loader refuses.
	if inline && document.render().len() as u64 > MAX_CONFIG_BYTES {
		return Err(format!(
			"the rewritten configuration would be larger than {MAX_CONFIG_BYTES} bytes"
		));
	}
	if inline_only.is_none() {
		super::protected::refuse(&config, path, &files)?;
		let base = directory_of(path)?;
		if mode == Mode::Unseal {
			shared::refuse_readable(&files)?;
			refuse_unrepresentable(&run, &files)?;
		}
		// A file one setting keeps from being sealed stays for every setting
		// that reaches it, whatever the path or link.
		let excluded = shared::excluded(&files, |name| run.kept(name).is_some());
		let read = Read {
			path,
			text,
			data_dir: config.data_dir.clone(),
		};
		// No writer of the configuration waits while this run waits for a file.
		drop(locked);
		#[cfg(test)]
		if let Some(hook) = AFTER_PREFLIGHT.take() {
			hook(path);
		}
		let rules = Rules {
			run: &run,
			read: &read,
			base: &base,
			excluded: &excluded,
			protected: &config,
		};
		for (name, file) in files {
			// What a run killed before its rename left beside the file.
			if !dry_run && let Some(real) = shared::resolved(&file) {
				announce_swept(&sweep_beside(&real));
			}
			rewrite_file(&rules, &name, &file, dry_run, &mut outcome)?;
		}
		// The files first: each is readable in either form, so the
		// configuration loads whatever point the run reaches. It is written
		// last, and only if it still reads as it did.
		if inline && !dry_run {
			let _held = read.hold_unchanged(run.split)?;
			document.commit()?;
		}
	} else if inline && !dry_run {
		document.commit()?;
	}
	Ok(outcome)
}

/// Refuse, before any file is written, a secret file holding a value that
/// would not read the same in the clear. A file that cannot be read is left
/// to the rewrite.
fn refuse_unrepresentable(run: &Run, files: &[(String, String)]) -> Result<(), String> {
	for (name, file) in files {
		let expanded;
		let file = if file.contains("${") {
			expanded = sealed::expanded(file).map_err(|error| format!("{name}: {error}"))?;
			&expanded
		} else {
			file
		};
		if let Ok(content) = sealed::read_bounded(Path::new(file)) {
			run.decide(name, content.trim(), true)?;
		}
	}
	Ok(())
}

/// The canonical directory of the configuration file at `path`.
fn directory_of(path: &Path) -> Result<PathBuf, String> {
	let parent = path
		.parent()
		.filter(|parent| !parent.as_os_str().is_empty())
		.unwrap_or(Path::new("."));
	fs::canonicalize(parent)
		.map_err(|error| format!("cannot resolve {}: {error}", parent.display()))
}

/// What holds for every secret file of one walk.
struct Rules<'a> {
	run: &'a Run,
	read: &'a Read<'a>,
	base: &'a Path,
	excluded: &'a BTreeMap<shared::Id, String>,
	/// The configuration whose files no secret setting may reach.
	protected: &'a crate::config::Config,
}

fn rewrite_file(
	rules: &Rules<'_>,
	name: &str,
	file: &str,
	dry_run: bool,
	outcome: &mut Outcome,
) -> Result<(), String> {
	let &Rules {
		run,
		read: config,
		base,
		excluded,
		protected,
	} = rules;
	let label = format!("{name} (file contents)");
	// Sealing leaves a path written as a reference as it is. Taking the seal
	// off or moving it to another key follows it to the file loading reads.
	let expanded;
	let file = if file.contains("${") {
		if run.mode == Mode::Seal {
			let content = sealed::expanded(file).and_then(|path| {
				match sealed::read_bounded(Path::new(&path)) {
					Ok(content) => Ok(run.retired(content.trim())),
					Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
					Err(error) => Err(error.to_string()),
				}
			});
			if content.unwrap_or(run.has_retired) {
				outcome.retired.push(label.clone());
			}
			outcome.left.push((label, REFERENCE));
			return Ok(());
		}
		expanded = sealed::expanded(file).map_err(|error| format!("{name}: {error}"))?;
		expanded.as_str()
	} else {
		file
	};
	// The file is held from the read to the replacement, so a run under another
	// configuration decides on what this one leaves. One file at a time, and
	// before the configuration lock.
	let read = fs::canonicalize(file).and_then(|real| {
		let held = (!dry_run).then(|| shared::hold(&real)).transpose()?;
		// Taken before the read, so a change made after it shows.
		let seen = held.as_ref().map(fs::File::metadata).transpose()?;
		sealed::read_bounded(&real).map(|content| (held, seen, real, content))
	});
	let (_held, seen, real, content) = match read {
		Ok(read) => read,
		Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
			return Err(format!("cannot lock {file}: {error}"));
		}
		// Nothing is there to open again.
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
		Err(error) if run.mode == Mode::Seal => {
			tracing::debug!(%error, setting = name, "secret file not read");
			if run.has_retired {
				outcome.retired.push(label.clone());
			}
			outcome.left.push((label, UNREADABLE));
			return Ok(());
		}
		Err(error) => return Err(format!("cannot read {file}: {error}")),
	};
	// A link may have moved since the preflight, so the file it leads to now is
	// checked against the protected ones, here and again before it is written.
	let target = real
		.to_str()
		.ok_or_else(|| format!("{name}: the path is not UTF-8"))?;
	let target = [(name.to_string(), target.to_string())];
	super::protected::refuse(protected, config.path, &target)?;
	let content = content.trim();
	if content.is_empty() {
		return Ok(());
	}
	let metadata =
		fs::metadata(&real).map_err(|error| format!("cannot read {}: {error}", real.display()))?;
	// The setting whose rules the file follows.
	let ruled = excluded
		.get(&shared::id(&metadata))
		.map_or(name, String::as_str);
	// Sealing leaves a plain file outside the configuration directory as it
	// is; a sealed one is rewritten wherever it is when its key goes away.
	if run.mode == Mode::Seal && !sealed::is_sealed(content) && !real.starts_with(base) {
		outcome.left.push((label, OUTSIDE));
		return Ok(());
	}
	// A file is not an environment template, so its content may hold "${";
	// only the reasons to keep it apply when sealing.
	let next = match run.mode {
		Mode::Seal if !sealed::is_sealed(content) => match run.kept(ruled) {
			Some(reason) => Next::Leave(reason),
			None if metadata.nlink() > 1 => Next::Leave(LINKED),
			None => Next::Write(sealed::seal(&run.crypto, content)?),
		},
		_ => match run.decide(ruled, content, true)? {
			Next::Write(_) if run.mode == Mode::Seal && metadata.nlink() > 1 => {
				Next::Leave(LINKED_RETIRED)
			}
			next => next,
		},
	};
	match next {
		Next::Keep => {}
		Next::Leave(reason) => {
			if run.mode == Mode::Seal && run.retired(content) {
				outcome.retired.push(label.clone());
			}
			outcome.left.push((label, reason));
		}
		Next::Write(next) => {
			if run.mode == Mode::Unseal {
				shared::private(&real, &metadata)?;
			}
			// There is one when this is not a dry run.
			if let Some(seen) = &seen {
				let _config = config.hold_unchanged(run.split)?;
				super::protected::refuse(protected, config.path, &target)?;
				#[cfg(test)]
				if let Some(hook) = BEFORE_REPLACE.take() {
					hook(&real);
				}
				replace_file(&real, seen, next.as_bytes())
					.map_err(|error| format!("cannot write {}: {error}", real.display()))?;
			}
			outcome.changed.push(label);
		}
	}
	Ok(())
}

#[cfg(test)]
thread_local! {
	/// Run once on this thread after the preflight and before the first secret
	/// file, with the configuration's path.
	pub(super) static AFTER_PREFLIGHT: std::cell::Cell<Option<fn(&Path)>> =
		const { std::cell::Cell::new(None) };
	/// Run once on this thread before the replacement of a secret file starts,
	/// with the file's path.
	pub(super) static BEFORE_REPLACE: std::cell::Cell<Option<fn(&Path)>> =
		const { std::cell::Cell::new(None) };
	/// Run once on this thread when the staged copy of a secret file is made
	/// and before the checks that precede its rename, with the file's path.
	pub(super) static BEFORE_RENAME: std::cell::Cell<Option<fn(&Path)>> =
		const { std::cell::Cell::new(None) };
}

/// Refuse when `path` no longer names the file `seen` describes, or that file
/// was written, linked or given another owner or mode since.
fn unchanged(path: &Path, seen: &fs::Metadata) -> std::io::Result<()> {
	let stamp = |of: &fs::Metadata| {
		(
			shared::id(of),
			of.len(),
			(of.mtime(), of.mtime_nsec()),
			(of.ctime(), of.ctime_nsec()),
			(of.mode(), of.uid(), of.gid(), of.nlink()),
		)
	};
	if fs::metadata(path).is_ok_and(|now| stamp(&now) == stamp(seen)) {
		return Ok(());
	}
	Err(std::io::Error::other(
		"config changed while editing; retry the command",
	))
}

/// Replace the file at `path`, read as `seen`, with `bytes`, keeping its owner
/// and mode.
fn replace_file(path: &Path, seen: &fs::Metadata, bytes: &[u8]) -> std::io::Result<()> {
	unchanged(path, seen)?;
	let parent = path
		.parent()
		.ok_or_else(|| std::io::Error::other("the file has no directory"))?;
	// Before anything is made: the copy would lose the list of the file, and
	// would inherit the default list of the directory.
	crate::storage::access_list::refuse(path)?;
	crate::storage::access_list::refuse_default(parent, path)?;
	// A name the sweep takes, so the copy a killed run leaves is removed.
	let staged = staged_path(parent);
	let mut options = fs::OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(&staged)?;
	let written = file
		.write_all(bytes)
		.and_then(|()| preserve_owner(&file, seen))
		.and_then(|()| file.set_permissions(seen.permissions()))
		.and_then(|()| file.sync_all())
		.and_then(|()| {
			#[cfg(test)]
			if let Some(hook) = BEFORE_RENAME.take() {
				hook(path);
			}
			crate::storage::access_list::refuse(path)?;
			// The directory may have been given a default list since the copy
			// was made.
			crate::storage::access_list::refuse_default(parent, path)?;
			// A writer that renames over the file does not take the lock this
			// run holds. One that does so between this check and the rename is
			// not seen.
			unchanged(path, seen)?;
			fs::rename(&staged, path)
		});
	if let Err(error) = written {
		let _ = fs::remove_file(&staged);
		return Err(error);
	}
	fs::File::open(parent).and_then(|directory| directory.sync_all())
}
