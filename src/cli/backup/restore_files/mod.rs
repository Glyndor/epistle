//! Validate archive paths before replacing files under the data directory,
//! then lay the files down as the archive is read.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::tar_format::Reader;
use crate::util::fs_walk::rooted;
use crate::util::path_component::{BY_ID, StateFile, is_container, linked_id};

mod unnamed;

pub(super) use unnamed::refuse_taken_names;

/// The compose file of the stack: a restore keeps the one already in place.
const COMPOSE_FILE: &str = "compose/compose.yaml";

/// The most bytes a UID counter or UIDVALIDITY file may hold.
const COUNTER_LIMIT: u64 = 64;

#[cfg(test)]
thread_local! {
	/// The durability steps of a restore in the order they ran: `sync <path>`
	/// for a file synced, `rename <path>` for a file renamed into place, both
	/// with the path relative to `data_dir`.
	pub(super) static DURABILITY: std::cell::RefCell<Vec<String>> =
		const { std::cell::RefCell::new(Vec::new()) };
}

/// Check every file entry of the archive against `data_dir` without writing
/// anything, so a restore can learn that it cannot lay the files down before
/// it changes the database. `names` are the archive names of all members.
pub(super) fn check_files(names: &[&str], data_dir: &Path) -> io::Result<()> {
	checked_paths(names, data_dir).map(drop)
}

/// The names of the members of an archive, checked the way a restore checks
/// them: the same path twice, or a path that sits under another path, is
/// refused. The names are already known to be relative paths.
pub(super) fn check_names(names: &[&str]) -> io::Result<()> {
	let paths = names
		.iter()
		.filter_map(|&name| {
			if !lays_down(name) {
				return None;
			}
			relative_path(name).ok()
		})
		.collect::<Vec<_>>();
	refuse_colliding(&paths)
}

/// The content of a UID counter member, refused when it is not a number, as a
/// restore refuses it.
pub(super) fn check_state_content(content: &[u8]) -> io::Result<()> {
	if parse_number(content).is_none() {
		return Err(io::Error::other(
			"the archive holds a UID counter that is not a number; it was not laid down",
		));
	}
	Ok(())
}

fn checked_paths<'a>(names: &[&'a str], data_dir: &Path) -> io::Result<Vec<&'a Path>> {
	let paths = names
		.iter()
		.filter_map(|&name| {
			// `database.sql` is the database dump; it goes to the
			// database restore step, not to `data_dir`. Laying it down
			// under `data_dir/database.sql` would make the next backup
			// carry it again, expose it to anything that walks the
			// data directory, and is not how the archive describes it
			// (it lives at the archive root, not under the `data/`
			// prefix that everything else uses). Skip the entry here;
			// `restore` extracts the SQL bytes from the same archive and
			// hands them straight to the database restore step.
			if !lays_down(name) {
				return None;
			}
			let checked = relative_path(name).and_then(|relative| {
				validate_destination(data_dir, &behind_account_link(data_dir, relative))
					.map(|()| relative)
			});
			Some(checked)
		})
		.collect::<io::Result<Vec<_>>>()?;
	refuse_colliding(&paths)?;
	unnamed::refuse_unnamed_folders(&paths, data_dir)?;
	Ok(paths)
}

/// Refuse entries that cannot all be laid down: the same path twice, or a
/// path that sits under another entry's path (a file cannot also be a
/// directory). Found here, before the database is loaded, rather than when
/// the write fails with the database already committed.
pub(super) fn refuse_colliding(paths: &[&Path]) -> io::Result<()> {
	let distinct: std::collections::HashSet<&Path> = paths.iter().copied().collect();
	if distinct.len() != paths.len() {
		return Err(io::Error::other("archive names the same path twice"));
	}
	for path in paths {
		if path
			.ancestors()
			.skip(1)
			.any(|parent| distinct.contains(parent))
		{
			return Err(io::Error::other(
				"archive has a path that lies under another entry's path",
			));
		}
	}
	Ok(())
}

/// Lay the files of an archive down under `data_dir`, reading each one from
/// `reader` as it comes. The names are checked again as they are reached.
/// Returns the notes a restore prints about what it kept in place.
pub(super) fn lay_stream<R: Read>(
	reader: &mut Reader<R>,
	data_dir: &Path,
) -> io::Result<Vec<String>> {
	let mut layout = Layout::default();
	while let Some(member) = reader.next_member()? {
		if !lays_down(&member.name) {
			continue;
		}
		let relative = relative_path(&member.name)?;
		validate_destination(data_dir, relative)?;
		layout.write(data_dir, relative, member.mode, reader)?;
	}
	layout.finish()?;
	Ok(layout.notes)
}

/// What a restore has done so far, until its last file is down.
#[derive(Default)]
struct Layout {
	/// The UIDVALIDITY of each folder that a restore moves on, which is
	/// written before the counter it goes with.
	validity: BTreeMap<PathBuf, u32>,
	/// The UIDVALIDITY each folder had in place before this restore wrote to
	/// it, read once so that an archived file written later does not hide it.
	live: BTreeMap<PathBuf, Option<u32>>,
	/// Directories that gained or lost an entry, synced once at the end.
	dirs: BTreeSet<PathBuf>,
	notes: Vec<String>,
}

impl Layout {
	fn write(
		&mut self,
		data_dir: &Path,
		relative: &Path,
		mode: u32,
		data: &mut dyn Read,
	) -> io::Result<()> {
		if relative == Path::new(COMPOSE_FILE) && data_dir.join(relative).exists() {
			self.notes.push(format!(
				"kept the compose file in place; the archived {COMPOSE_FILE} was not applied, because it may name another database image"
			));
			return Ok(());
		}
		if relative.file_name() == Some(OsStr::new(StateFile::UidNext.name())) {
			let archived = read_state(data)?;
			check_state_content(&archived)?;
			self.note_counter(data_dir, relative, &archived)?;
			return write_file(data_dir, relative, mode, &mut &archived[..], &mut self.dirs);
		}
		if relative.file_name() == Some(OsStr::new(StateFile::UidValidity.name())) {
			let archived = read_state(data)?;
			return self.write_validity(data_dir, relative, mode, &archived);
		}
		write_file(data_dir, relative, mode, data, &mut self.dirs)?;
		if relative.file_name() == Some(OsStr::new(StateFile::JmapJournal.name())) {
			forget_jmap_epoch(data_dir, relative)?;
		}
		Ok(())
	}

	/// A restored counter lower than the one in place would hand out UIDs that
	/// clients already hold for other messages. The folder's UIDVALIDITY is
	/// written, and synced, before the lower counter is renamed into place, so
	/// a counter that went back never sits beside the old UIDVALIDITY.
	fn note_counter(
		&mut self,
		data_dir: &Path,
		relative: &Path,
		archived: &[u8],
	) -> io::Result<()> {
		let Some(folder) = relative.parent() else {
			return Ok(());
		};
		let (Some(live), Some(restored)) = (
			live_number(data_dir, folder, StateFile::UidNext.name())?,
			parse_number(archived),
		) else {
			return Ok(());
		};
		if restored >= live {
			return Ok(());
		}
		let validity = self.bumped_validity(data_dir, folder)?;
		let file = folder.join(StateFile::UidValidity.name());
		let text = validity.to_string();
		write_file(data_dir, &file, 0o600, &mut text.as_bytes(), &mut self.dirs)?;
		Ok(())
	}

	/// The UIDVALIDITY a folder takes when a restore moves its counter back, or
	/// finds an older UIDVALIDITY archived: the one in place plus two, or a new
	/// one from the clock when no UIDVALIDITY is in place. It is decided once
	/// per folder.
	fn bumped_validity(&mut self, data_dir: &Path, folder: &Path) -> io::Result<u32> {
		if let Some(bumped) = self.validity.get(folder) {
			return Ok(*bumped);
		}
		let bumped = match self.live_validity(data_dir, folder)? {
			Some(live) => live.saturating_add(2),
			None => clock_validity(),
		};
		self.validity.insert(folder.to_path_buf(), bumped);
		Ok(bumped)
	}

	/// Writes an archived UIDVALIDITY. A value older than the one in place moves
	/// the folder on, as a counter that went back does, and a folder that has a
	/// new value keeps it: an older archive never restores a UIDVALIDITY that
	/// clients have already seen replaced.
	fn write_validity(
		&mut self,
		data_dir: &Path,
		relative: &Path,
		mode: u32,
		archived: &[u8],
	) -> io::Result<()> {
		let folder = relative.parent().unwrap_or(Path::new(""));
		let live = self.live_validity(data_dir, folder)?;
		let older = matches!(
			(live, parse_number(archived)),
			(Some(live), Some(restored)) if live > restored
		);
		if older {
			self.bumped_validity(data_dir, folder)?;
		}
		match self.validity.get(folder).copied() {
			Some(bumped) => {
				let text = bumped.to_string();
				write_file(
					data_dir,
					relative,
					mode,
					&mut text.as_bytes(),
					&mut self.dirs,
				)
			}
			None => write_file(data_dir, relative, mode, &mut &archived[..], &mut self.dirs),
		}
	}

	/// The UIDVALIDITY a folder has in place, read the first time this restore
	/// asks for it, before an archived file can replace it.
	fn live_validity(&mut self, data_dir: &Path, folder: &Path) -> io::Result<Option<u32>> {
		if let Some(known) = self.live.get(folder) {
			return Ok(*known);
		}
		let found = live_number(data_dir, folder, StateFile::UidValidity.name())?
			.filter(|value| *value > 0);
		self.live.insert(folder.to_path_buf(), found);
		Ok(found)
	}

	/// Syncs the directories this restore changed. Each file was synced when it
	/// was written.
	fn finish(&mut self) -> io::Result<()> {
		for dir in std::mem::take(&mut self.dirs) {
			File::open(&dir)?.sync_all()?;
			durability("syncdir", &dir);
		}
		Ok(())
	}
}

/// A UIDVALIDITY taken from the clock: the seconds since the epoch, never zero.
fn clock_validity() -> u32 {
	let seconds = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	u32::try_from(seconds).unwrap_or(u32::MAX).max(1)
}

/// Refuse an archived UID counter or UIDVALIDITY that [`read_state`] would
/// refuse, judged from the size each member records, before anything is
/// written. `members` are the archive names with their sizes.
pub(super) fn check_state_sizes(members: &[(&str, u64)]) -> io::Result<()> {
	for (name, size) in members {
		let state = Path::new(name).file_name();
		let counter = state == Some(OsStr::new(StateFile::UidNext.name()))
			|| state == Some(OsStr::new(StateFile::UidValidity.name()));
		if counter && *size > COUNTER_LIMIT {
			return Err(io::Error::other(
				"the archive holds a UID counter or UIDVALIDITY that is too large",
			));
		}
	}
	Ok(())
}

/// The number in the state file `name` of `folder` under `data_dir`, or `None`
/// when the file is not there or does not hold one. Any other read error stops
/// the restore, so a counter that cannot be read is never taken for a missing one.
fn live_number(data_dir: &Path, folder: &Path, name: &str) -> io::Result<Option<u32>> {
	match rooted::read(data_dir, data_dir.join(folder).join(name)) {
		Ok(bytes) => Ok(parse_number(&bytes)),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(error),
	}
}

/// The bytes of a state file as a number, `None` when they are not one.
fn parse_number(bytes: &[u8]) -> Option<u32> {
	std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

/// The bytes of an archived counter or UIDVALIDITY, read whole. A number has a
/// few digits, so anything past [`COUNTER_LIMIT`] is refused.
fn read_state(data: &mut dyn Read) -> io::Result<Vec<u8>> {
	let mut bytes = Vec::new();
	data.take(COUNTER_LIMIT + 1).read_to_end(&mut bytes)?;
	if bytes.len() as u64 > COUNTER_LIMIT {
		return Err(io::Error::other(
			"the archive holds a UID counter or UIDVALIDITY that is too large",
		));
	}
	Ok(bytes)
}

/// [`lay_stream`] over entries held in memory, for the tests of the layout.
#[cfg(test)]
pub(super) fn lay_files(entries: &[(String, u32, Vec<u8>)], data_dir: &Path) -> io::Result<()> {
	let names: Vec<&str> = entries.iter().map(|(name, _, _)| name.as_str()).collect();
	check_files(&names, data_dir)?;
	let mut tar = Vec::new();
	for (name, mode, data) in entries {
		tar.extend_from_slice(&super::tar_format::member_blocks(
			name,
			*mode,
			data.len() as u64,
		));
		tar.extend_from_slice(data);
		tar.resize(tar.len().div_ceil(512) * 512, 0);
	}
	tar.extend_from_slice(&[0u8; 1024]);
	lay_stream(&mut Reader::new(&tar[..], u64::MAX), data_dir).map(drop)
}

/// What a failed database load says about the state it left. `psql` runs the
/// dump in one transaction that stops at the first error, so a failure it
/// reports leaves the database as it was. When the failure is not a `psql`
/// exit (the exec was cut, the engine lost the process), nobody can know
/// whether the transaction committed, and the message says to check.
pub(super) fn load_failure_state(error: &super::db_dump::BackupError, data_dir: &Path) -> String {
	match error {
		super::db_dump::BackupError::Interrupted(_) => format!(
			"nothing was restored, so the database and the files under {} are unchanged",
			data_dir.display()
		),
		super::db_dump::BackupError::CommandFailed { code: Some(_), .. } => format!(
			"psql rolled the dump back, so the database and the files under {} are unchanged",
			data_dir.display()
		),
		_ => format!(
			"it is not known whether the dump was committed, so check the database with `epistle db status` before relying on it; the files under {} are unchanged",
			data_dir.display()
		),
	}
}

/// Whether an archive entry is written under `data_dir`. `database.sql` goes
/// to the database restore step instead. A JMAP journal header is never
/// restored: the restored journal is older than what clients may hold, and
/// without its header the next JMAP request starts a new epoch, so every
/// client resyncs once instead of trusting positions that were rewound.
pub(super) fn lays_down(name: &str) -> bool {
	name != "data/.store.lock"
		&& name != super::DATABASE_SQL_NAME
		&& Path::new(name).file_name() != Some(OsStr::new(StateFile::JmapState.name()))
}

/// Drop the journal header next to a restored journal, which `--force` may
/// have left from the data directory being overwritten.
fn forget_jmap_epoch(data_dir: &Path, journal: &Path) -> io::Result<()> {
	let header = data_dir
		.join(journal)
		.with_file_name(StateFile::JmapState.name());
	match std::fs::remove_file(header) {
		Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
		_ => Ok(()),
	}
}

pub(super) fn relative_path(name: &str) -> io::Result<&Path> {
	let relative = name
		.strip_prefix("data/")
		.ok_or_else(|| io::Error::other("unsupported archive entry name"))?;
	// Path::components normalizes repeated separators and interior dots; reject them first.
	if relative
		.split('/')
		.any(|part| part.is_empty() || part == ".")
		|| Path::new(relative)
			.components()
			.any(|component| !matches!(component, Component::Normal(_)))
	{
		return Err(io::Error::other(
			"archive entry path is not a normal relative path",
		));
	}
	Ok(Path::new(relative))
}

fn refuse_symlink(path: &Path) -> io::Result<()> {
	match std::fs::symlink_metadata(path) {
		Ok(metadata) if metadata.is_symlink() => {
			Err(io::Error::other("restore path contains a symlink"))
		}
		Ok(_) => Ok(()),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
		Err(error) => Err(error),
	}
}

fn validate_destination(data_dir: &Path, relative: &Path) -> io::Result<()> {
	refuse_symlink(data_dir)?;
	let mut path = data_dir.to_path_buf();
	for component in relative.components() {
		path.push(component);
		refuse_symlink(&path)?;
	}
	Ok(())
}

/// `relative` as the check of it sees it: under the link of a moved account,
/// the folder the link leads to. The restore renames that folder back over the
/// link before it writes, so the link itself is no reason to refuse.
fn behind_account_link(data_dir: &Path, relative: &Path) -> PathBuf {
	let accounts = data_dir.join("accounts");
	let mut parts = relative.components();
	if let (Some(first), Some(name)) = (parts.next(), parts.next())
		&& first.as_os_str() == "accounts"
		&& is_container(&accounts, BY_ID)
		&& let Some(id) = linked_id(&accounts.join(name))
	{
		return Path::new("accounts")
			.join(BY_ID)
			.join(id)
			.join(parts.as_path());
	}
	relative.to_path_buf()
}

pub(super) fn create_temp(parent: &Path) -> io::Result<(File, PathBuf)> {
	static NEXT: AtomicU64 = AtomicU64::new(0);
	for _ in 0..128 {
		let id = NEXT.fetch_add(1, Ordering::Relaxed);
		let path = parent.join(format!(".epistle-restore-{}-{id}", std::process::id()));
		match OpenOptions::new()
			.write(true)
			.create_new(true)
			.mode(0o600)
			.custom_flags(libc::O_NOFOLLOW)
			.open(&path)
		{
			Ok(file) => return Ok((file, path)),
			Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
			Err(error) => return Err(error),
		}
	}
	Err(io::Error::new(
		io::ErrorKind::AlreadyExists,
		"restore temporary names are occupied",
	))
}

/// Write `content` to `relative` under `data_dir`, atomically: the bytes go to a
/// temporary file, are synced, and are renamed over the destination. Every
/// directory the write touches is added to `dirs` for the final sync.
fn write_file(
	data_dir: &Path,
	relative: &Path,
	mode: u32,
	content: &mut dyn Read,
	dirs: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
	let dest = data_dir.join(relative);
	let parent = dest
		.parent()
		.ok_or_else(|| io::Error::other("missing restore parent"))?;
	validate_destination(data_dir, relative)?;
	// If the restore target didn't exist yet, `create_dir_all` below will
	// make it under the host umask (typically 022), landing at 0755. Pin
	// `data_dir` itself to 0700 only when restore was the one that made
	// it: an operator's data_dir keeps its mode.
	let data_dir_pre_existed = data_dir.exists();
	std::fs::create_dir_all(parent)?;
	if !data_dir_pre_existed {
		std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
	}
	// Tighten every directory from `data_dir` down to the leaf parent to
	// `0700`, regardless of the host umask. `create_dir_all` walks the
	// chain and only creates what is missing, so an existing `secrets/`
	// left over from a lax tar build must also be locked down here.
	tighten_dir_chain(data_dir, parent)?;
	validate_destination(data_dir, relative)?;
	let (mut file, temp) = create_temp(parent)?;
	// Secret material is always `0600` on restore, regardless of what the
	// archive claimed. A tar built with a permissive umask (or by an
	// attacker who edited the header) must not bring a credential back
	// group- or world-readable.
	let mode = enforced_mode_for(relative, mode & 0o777);
	let result: io::Result<()> = (|| {
		io::copy(content, &mut file)?;
		file.set_permissions(std::fs::Permissions::from_mode(mode))?;
		// The bytes are on disk before the rename makes them the file.
		file.sync_all()?;
		durability("sync", relative);
		validate_destination(data_dir, relative)?;
		std::fs::rename(&temp, &dest)?;
		durability("rename", relative);
		Ok(())
	})();
	// Remove the temporary file on errors; a successful rename already consumed it.
	let _ = std::fs::remove_file(&temp);
	result?;
	dirs.extend(
		parent
			.ancestors()
			.take_while(|dir| dir.starts_with(data_dir))
			.map(Path::to_path_buf),
	);
	Ok(())
}

/// Record a durability step for the tests, which check the order of syncs
/// and renames.
fn durability(event: &str, path: &Path) {
	#[cfg(test)]
	DURABILITY.with(|log| log.borrow_mut().push(format!("{event} {}", path.display())));
	#[cfg(not(test))]
	let _ = (event, path);
}

/// Walk from the leaf `parent` up to (but not including) `data_dir` and
/// re-apply `0700` on every directory it touches. `data_dir` itself is left
/// alone by this helper; the call site tightens it only when restore was the
/// one that created it (see [`write_file`]). `set_permissions` is not affected
/// by the umask, so the result holds whatever mask the host runs with.
fn tighten_dir_chain(data_dir: &Path, parent: &Path) -> io::Result<()> {
	let mut current = parent;
	while current != data_dir {
		std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o700))?;
		match current.parent() {
			Some(next) if next.starts_with(data_dir) => current = next,
			_ => break,
		}
	}
	Ok(())
}

/// The permission bits to write to `relative` on restore. Secret material is
/// tightened to `0600`; root-level operator config (`config.toml`) keeps the
/// owner bits the archive recorded but with any group or other bits stripped,
/// so a permissive umask on the source host cannot bring the live config back
/// group- or world-readable; ordinary files keep the mode the archive
/// recorded (already masked to the bottom 9 bits by the caller). `relative`
/// is the path inside `data_dir`, with `data/` and `./` stripped by
/// [`relative_path`].
pub(super) fn enforced_mode_for(relative: &Path, archived_mode: u32) -> u32 {
	if is_private_key_path(relative) {
		0o600
	} else if is_root_config_path(relative) {
		// Owner bits preserved, group and other dropped. An executable
		// archive entry still lands as `0700`; a `0644` archive lands as
		// `0600`; nothing reaches `data_dir` with another user able to read.
		archived_mode & 0o700
	} else {
		archived_mode
	}
}

/// True for `config.toml` at the root of `data_dir`. The live server reads
/// this file with each request, so it is the one config file the operator
/// cares about being unmodifiable from the outside; everything under
/// `secrets/`, `accounts/`, or named `accounts.toml` is handled by
/// [`is_private_key_path`] instead.
pub(super) fn is_root_config_path(relative: &Path) -> bool {
	relative.to_string_lossy() == "config.toml"
}

/// True for paths that carry credential material and so must always land at
/// `0600` on restore, regardless of what the archive's mode field records.
///
/// The rule is "credential store or key, everything else round-trips". A
/// public certificate or a message body is not secret and the operator
/// chmod'd it deliberately, so the archive mode is honoured there. Anything
/// whose content is secret by definition gets the hard floor:
/// signing keys, per-server pseudonyms, the global account store, and the
/// whole `secrets/` tree. New key-shaped additions should land here too
/// rather than rely on the archive author getting the mode right by hand.
pub(super) fn is_private_key_path(relative: &Path) -> bool {
	let path_str = relative.to_string_lossy();
	// Exact filenames: anything that sits at the data_dir root and is a known
	// server-wide key. The match is by tail so `accounts/<name>/key` (if such
	// a path is ever added) does not collide.
	if path_str == "log-pseudonym.key" || path_str.ends_with("/log-pseudonym.key") {
		return true;
	}
	// The global account store holds every account's credentials, not just the
	// ones living under `accounts/`, so the root file needs the floor too.
	// Recovery-code hashes of the second factors.
	if path_str == crate::directory_store::SECOND_FACTOR_FILE {
		return true;
	}
	if path_str == "accounts.toml" {
		return true;
	}
	// The hosted-domain state holds the SRS secret of every domain added
	// through it.
	if path_str == crate::domain::state::FILE_NAME {
		return true;
	}
	// Anything under `secrets/` is a credential by where it is stored: the
	// database password, the at-rest storage key, per-feature API tokens.
	if path_str.starts_with("secrets/") {
		return true;
	}
	// Any file ending in `.key` is private by convention: DKIM selectors
	// (`dkim-edNN.key`), the storage at-rest key, the TLS private key, and
	// so on. PEM private keys live in `.pem` (TLS/ACME/ARC), also secret.
	let last = relative
		.file_name()
		.map(|s| s.to_string_lossy().into_owned())
		.unwrap_or_default();
	if last.ends_with(".key") || last.ends_with(".pem") {
		return true;
	}
	// Account stores hold TOTP seeds and credentials and so are secret too,
	// and the per-account secret-bearing files live under `accounts/<name>/`.
	if path_str.starts_with("accounts/") && (last.ends_with(".toml") || last.ends_with(".json")) {
		return true;
	}
	false
}

#[cfg(test)]
mod tests;
