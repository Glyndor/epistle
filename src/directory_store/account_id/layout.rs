//! Moving the folder of each account under its identifier, and back.
//!
//! `serve` moves `accounts/<name>` to `accounts/by-id/<identifier>` when it
//! starts and leaves the link `accounts/<name>` in its place (see
//! `util::path_component`). The move is one rename for each account, under the
//! admission lock of the account. Before it, the folder is given a record of
//! its name, which is the journal of the move: a process that stops between
//! the rename and the link leaves a folder that says where its link belongs,
//! and the next start makes it. The same record makes the links again after a
//! restore, since a backup carries no links.
//!
//! The record alone never decides: a folder is linked to a name only while the
//! identifier the store gives that name is the folder's. A name can be removed
//! and given to somebody else while a folder has no link, so a link found
//! leading to another identifier is taken away too.
//!
//! `stack rollback` undoes the move with [`give_back`], for a release that
//! knows only `accounts/<name>`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::AccountId;
#[cfg(test)]
use crate::util::path_component::AccountName;
use crate::util::path_component::{
	BY_ID, CONTAINER_MARK, NAME_RECORD, is_container, linked_id, read_name_record,
};
use crate::util::path_containment::contained;
use container::prepare_container;
pub(crate) use left::left_under_by_id;
use window::Window;

/// The resolved `accounts` directory, when the data directory has one. One
/// whose `by-id` is a symbolic link is refused before anything walks it.
fn accounts_dir(data_dir: &Path) -> io::Result<Option<PathBuf>> {
	if !data_dir.join("accounts").is_dir() {
		return Ok(None);
	}
	let root = contained(data_dir, &data_dir.join("accounts"))?;
	match fs::symlink_metadata(root.join(BY_ID)) {
		Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
			ErrorKind::InvalidInput,
			"the account folder container must not be a symbolic link",
		)),
		Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
		_ => Ok(Some(root)),
	}
}

fn sync(dir: &Path) -> io::Result<()> {
	fs::File::open(dir)?.sync_all()
}

/// Record in `folder` the name it is linked from.
fn write_record(folder: &Path, name: &str) -> io::Result<()> {
	let record = folder.join(NAME_RECORD);
	crate::storage::write_secret(&record, format!("{name}\n").as_bytes())?;
	// Below the data directory: `accounts`, `by-id` for a moved folder, and it.
	let moved = folder.parent().and_then(Path::file_name) == Some(BY_ID.as_ref());
	let levels = if moved { 3 } else { 2 };
	let like = fs::metadata(folder)?;
	handover::hand_over(folder, levels, NAME_RECORD.as_ref(), &like)
}

/// The name `folder` records, when it records one that can be an account.
pub(super) fn read_record(folder: &Path) -> Option<String> {
	let file = fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
		.open(folder.join(NAME_RECORD))
		.ok()?;
	if !file.metadata().is_ok_and(|meta| meta.is_file()) {
		return None;
	}
	read_name_record(file)
}

fn link(accounts: &Path, name: &str, id: &str) -> io::Result<()> {
	std::os::unix::fs::symlink(Path::new(BY_ID).join(id), accounts.join(name))?;
	sync(accounts)
}

/// Move the folder `accounts/<name>` under `id` and link the name to it. A
/// folder already at that identifier is never replaced.
fn move_one(accounts: &Path, name: &str, id: AccountId) -> io::Result<bool> {
	let from = accounts.join(name);
	let id = id.to_string();
	let to = accounts.join(BY_ID).join(&id);
	match fs::symlink_metadata(&to) {
		Err(error) if error.kind() == ErrorKind::NotFound => {}
		Err(error) => return Err(error),
		Ok(_) => return Ok(false),
	}
	write_record(&from, name)?;
	fs::rename(&from, &to)?;
	if let Err(error) = link(accounts, name, &id) {
		// Without its link the folder would be out of reach until the next
		// start, so it goes back where it was.
		fs::rename(&to, &from)?;
		return Err(error);
	}
	sync(&accounts.join(BY_ID))?;
	Ok(true)
}

/// Whether `accounts/<name>` is a link to a folder other than the one of `id`.
fn leads_elsewhere(accounts: &Path, name: &str, id: AccountId) -> bool {
	linked_id(&accounts.join(name)).is_some_and(|led| led.parse::<AccountId>().ok() != Some(id))
}

/// The names whose link leads to the folder of another identifier than the one
/// recorded for them: the server refuses those accounts.
pub(crate) fn misled(data_dir: &Path) -> io::Result<Vec<String>> {
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(Vec::new());
	};
	let mut names: Vec<String> = super::recorded::recorded_ids(data_dir)?
		.ids
		.into_iter()
		.filter(|(name, id)| names::joins(name) && leads_elsewhere(&root, name, *id))
		.map(|(name, _)| name)
		.collect();
	names.sort();
	Ok(names)
}

/// Whether [`adopt`] would change anything. A start with nothing to move never
/// takes the store for itself.
pub(crate) fn pending(data_dir: &Path, accounts: &[(String, AccountId)]) -> io::Result<bool> {
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(false);
	};
	let Ok(registry) = stranded::registry(data_dir) else {
		return Ok(false);
	};
	let ids = names::plain(accounts);
	let container = is_container(&root, BY_ID);
	let movable = !ids.keys().any(|name| *name == BY_ID)
		&& (container
			|| match fs::read_dir(root.join(BY_ID)) {
				Err(error) if error.kind() == ErrorKind::NotFound => true,
				listed => listed?.next().is_none(),
			});
	if movable {
		for entry in fs::read_dir(&root)? {
			let entry = entry?;
			if entry.file_type()?.is_dir()
				&& let Ok(name) = entry.file_name().into_string()
				&& let Some(id) = ids.get(name.as_str())
				&& fs::symlink_metadata(root.join(BY_ID).join(id.to_string())).is_err()
			{
				return Ok(true);
			}
		}
	}
	if !container {
		return Ok(false);
	}
	if ids
		.iter()
		.any(|(name, id)| leads_elsewhere(&root, name, *id))
		|| !stranded::leftovers(&root, &registry, &ids)?.is_empty()
	{
		return Ok(true);
	}
	for (name, id) in &ids {
		if read_record(&root.join(BY_ID).join(id.to_string())).as_deref() == Some(*name)
			&& !fs::symlink_metadata(root.join(name)).is_ok_and(|meta| !meta.is_dir())
		{
			return Ok(true);
		}
	}
	aside::pending(&root)
}

/// Move the folder of every account of `accounts` that has one of its own
/// under its identifier, and return how many moved. An account that cannot be
/// moved is logged and keeps its folder. Nothing moves in a data directory
/// where `by-id` is the name of an account.
pub(crate) fn adopt(data_dir: &Path, accounts: &[(String, AccountId)]) -> io::Result<usize> {
	adopt_within(data_dir, accounts, crate::storage::lock::LOCK_WAIT)
}

/// [`adopt`] with `wait` as the one deadline of the whole pass.
fn adopt_within(
	data_dir: &Path,
	accounts: &[(String, AccountId)],
	wait: Duration,
) -> io::Result<usize> {
	let mut window = Window::new(wait);
	// Without the registry nothing tells whose folder is whose.
	if let Err(error) = stranded::registry(data_dir) {
		tracing::error!(%error, "no account folder is moved or linked: {}", stranded::repair(data_dir));
		return Ok(0);
	}
	relink_within(data_dir, accounts, &mut window)?;
	for stranded in stranded(data_dir)? {
		tracing::error!(
			account = %crate::log_id::account(&stranded.name),
			"{}",
			stranded.report()
		);
	}
	aside::redeliver(data_dir, &mut || window.expired())?;
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(0);
	};
	if accounts.iter().any(|(name, _)| name == BY_ID) {
		tracing::warn!(
			"an account is called by-id, the directory the account folders move into; the folders stay under the account names"
		);
		return Ok(0);
	}
	let ids = names::plain(accounts);
	let mut names = Vec::new();
	for entry in fs::read_dir(&root)? {
		let entry = entry?;
		// A link is an account that was moved already. The name is the one the
		// directory lists, so that a file system that ignores case moves a
		// folder for one account only.
		if entry.file_type()?.is_dir()
			&& let Ok(name) = entry.file_name().into_string()
			&& let Some(id) = ids.get(name.as_str())
		{
			names.push((name, *id));
		}
	}
	let mut moved = 0;
	for (name, id) in names {
		if !prepare_container(&root)? {
			tracing::warn!(
				"accounts/by-id holds data that is not the account folders, or is the folder of an account; the folders stay under the account names"
			);
			break;
		}
		let lock = crate::smtp::quota::delivery_lock_for(data_dir, &name);
		let Some(_held) = window.hold(&lock) else {
			continue;
		};
		match move_one(&root, &name, id) {
			Ok(true) => moved += 1,
			Ok(false) => tracing::warn!(
				account = %crate::log_id::account(&name),
				"a folder is already at the identifier of the account; its folder under the name is left as it is"
			),
			Err(error) => tracing::warn!(
				account = %crate::log_id::account(&name),
				%error,
				"the account folder could not be moved; it stays under the account name"
			),
		}
	}
	Ok(moved)
}

/// [`relink_within`] for a command that has no account store open: the identifiers
/// are the ones the data directory records.
pub(crate) fn relink_recorded(data_dir: &Path) -> io::Result<usize> {
	let mut window = Window::new(crate::storage::lock::LOCK_WAIT);
	relink_recorded_within(data_dir, &mut window)
}

/// [`relink_recorded`] in the time `window` gives.
fn relink_recorded_within(data_dir: &Path, window: &mut Window) -> io::Result<usize> {
	// With no folder moved there is nothing to read the identifiers for, and a
	// restore over a damaged `accounts.toml` is not stopped by it.
	if !accounts_dir(data_dir)?.is_some_and(|root| is_container(&root, BY_ID)) {
		return Ok(0);
	}
	relink_within(
		data_dir,
		&super::recorded::recorded_ids(data_dir)?.ids,
		window,
	)
}

/// [`relink_within`] with a deadline of its own.
#[cfg(test)]
fn relink(data_dir: &Path, accounts: &[(String, AccountId)]) -> io::Result<usize> {
	let mut window = Window::new(crate::storage::lock::LOCK_WAIT);
	relink_within(data_dir, accounts, &mut window)
}

/// Make the link of every moved folder whose name has none, and return how
/// many were made. A folder is linked only when `accounts` gives its recorded
/// name the identifier the folder is called by. A real directory found where
/// that link belongs was made while it was missing: it is set aside whole (see
/// [`aside`]), under the admission lock of the account. A link of an account of
/// `accounts` that leads to another identifier is removed when its folder is
/// known to be of another holder, and its folder is left where it is. A link
/// to a folder that may be the account's own is kept: the server refuses the
/// account, and the log and `status` say how to repair it.
/// It takes the locks in the time `window` gives.
fn relink_within(
	data_dir: &Path,
	accounts: &[(String, AccountId)],
	window: &mut Window,
) -> io::Result<usize> {
	names::report(accounts);
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(0);
	};
	if !is_container(&root, BY_ID) {
		return Ok(0);
	}
	// Every folder is read before any is linked: which one the file system
	// lists first says nothing about which holds the account.
	let mut folders: BTreeMap<String, Vec<String>> = BTreeMap::new();
	for entry in fs::read_dir(root.join(BY_ID))? {
		let entry = entry?;
		let Ok(id) = entry.file_name().into_string() else {
			continue;
		};
		if id.parse::<AccountId>().is_err() || !entry.file_type()?.is_dir() {
			continue;
		}
		if let Some(name) = read_record(&entry.path()) {
			folders.entry(name).or_default().push(id);
		}
	}
	let expected = names::plain(accounts);
	let registry = stranded::registry(data_dir)?;
	for (name, id) in &expected {
		if leads_elsewhere(&root, name, *id)
			&& linked_id(&root.join(name))
				.is_some_and(|led| stranded::former(&root, &registry, name, &led))
		{
			fs::remove_file(root.join(name))?;
			sync(&root)?;
			tracing::warn!(
				account = %crate::log_id::account(name),
				"the link of the account led to another identifier and is removed, so that its name reaches no folder of an earlier holder"
			);
		}
	}
	for name in stranded::leftovers(&root, &registry, &expected)? {
		fs::remove_file(root.join(&name))?;
		sync(&root)?;
		tracing::warn!(
			account = %crate::log_id::account(&name),
			"the link of a retired identifier under the name of no account is removed; its folder is kept"
		);
	}
	let mut made = 0;
	for (name, ids) in folders {
		let holds = expected.get(name.as_str()).copied();
		let (mine, others): (Vec<_>, Vec<_>) = ids
			.into_iter()
			.partition(|id| holds.is_some() && id.parse().ok() == holds);
		if !others.is_empty() {
			let found: Vec<_> = others
				.iter()
				.map(|id| format!("accounts/{BY_ID}/{id}"))
				.collect();
			tracing::warn!(
				account = %crate::log_id::account(&name),
				folders = %found.join(", "),
				"these folders record an account name that does not hold their identifier now, so they are not linked; each is kept as it is"
			);
		}
		let Some(id) = mine.first() else {
			continue;
		};
		// A delivery in flight finishes first, and none makes a directory
		// between the look at the name and its link.
		let lock = crate::smtp::quota::delivery_lock_for(data_dir, &name);
		let Some(_held) = window.hold(&lock) else {
			continue;
		};
		let at = root.join(&name);
		match fs::symlink_metadata(&at) {
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error),
			Ok(meta) if meta.is_dir() => aside::set_aside(&root, id, &name)?,
			Ok(_) => continue,
		}
		link(&root, &name, id)?;
		made += 1;
	}
	Ok(made)
}

/// Undo [`adopt`] for a release that reads `accounts/<name>` only: each linked
/// folder is renamed back over its link, and `by-id` goes when it is empty. It
/// can stop at any step and be run again. A folder that cannot be renamed
/// keeps its link, the others go back, and the first such error is returned.
pub(crate) fn give_back(data_dir: &Path) -> io::Result<usize> {
	give_back_within(data_dir, crate::storage::lock::LOCK_WAIT)
}

/// [`give_back`] waiting `wait` at most for the lock of each account.
pub(crate) fn give_back_within(data_dir: &Path, wait: Duration) -> io::Result<usize> {
	// An operator waits for this command: no deadline cuts the pass.
	relink_recorded_within(data_dir, &mut Window::each(wait))?;
	aside::redeliver(data_dir, &mut || false)?;
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(0);
	};
	let mut links = Vec::new();
	for entry in fs::read_dir(&root)? {
		let entry = entry?;
		if entry.file_type()?.is_symlink()
			&& let Some(id) = linked_id(&entry.path())
			&& let Ok(name) = entry.file_name().into_string()
		{
			links.push((name, id));
		}
	}
	let recorded = super::recorded::recorded_ids(data_dir)?;
	let registry = stranded::registry(data_dir)?;
	let mut moved = 0;
	let mut failed = None;
	for (name, id) in links {
		let at = root.join(&name);
		// A rename would take the folder of another holder under this name.
		let former = stranded::former(&root, &registry, &name, &id);
		if !former && recorded.doubts(&name, &id) {
			failed.get_or_insert(foreign::unsettled());
			continue;
		}
		if former || foreign::of_another(&recorded.ids, &name, None, &id) {
			fs::remove_file(&at)?;
			continue;
		}
		let folder = root.join(BY_ID).join(&id);
		if !fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir()) {
			fs::remove_file(&at)?;
			continue;
		}
		// The record is what brings the link back should this stop here.
		write_record(&folder, &name)?;
		fs::remove_file(&at)?;
		if let Err(error) = fs::rename(&folder, &at) {
			link(&root, &name, &id)?;
			failed.get_or_insert(error);
			continue;
		}
		match fs::remove_file(at.join(NAME_RECORD)) {
			Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
			_ => {}
		}
		sync(&root)?;
		moved += 1;
	}
	let container = root.join(BY_ID);
	if is_container(&root, BY_ID) {
		let mut kept = false;
		for entry in fs::read_dir(&container)? {
			kept |= entry?.file_name() != CONTAINER_MARK;
		}
		if !kept {
			fs::remove_file(container.join(CONTAINER_MARK))?;
			fs::remove_dir(&container)?;
		}
	}
	failed.map_or(Ok(moved), Err)
}

/// The folders under an identifier that no link leads to, each with the name
/// it records. One that records no name is logged: whose it is cannot be told.
pub(crate) fn unlinked(data_dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
	let mut found = Vec::new();
	for (id, path, recorded) in unlinked_all(data_dir)? {
		match recorded {
			Some(name) => found.push((name, path)),
			None => tracing::warn!(
				folder = %format!("accounts/{BY_ID}/{id}"),
				"a folder under accounts/by-id has no link and records no account name, so whose it is cannot be told; look at it by hand"
			),
		}
	}
	Ok(found)
}

/// The folders of [`unlinked`] whose identifier the registry of the data
/// directory gives to the name they record: the ones a start links. A folder of
/// an identifier that no account has now is not among them.
pub(crate) fn unlinked_owed(data_dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
	let folders = unlinked_all(data_dir)?;
	if folders.is_empty() {
		return Ok(Vec::new());
	}
	let given = super::recorded::recorded_ids(data_dir)?.ids;
	Ok(folders
		.into_iter()
		.filter_map(|(id, path, recorded)| {
			let name = recorded?;
			given
				.iter()
				.any(|(given_name, given_id)| *given_name == name && given_id.to_string() == id)
				.then_some((name, path))
		})
		.collect())
}

/// Every folder under an identifier that no link leads to: its identifier, its
/// path, and the name it records if it records one, with or without a name.
pub(crate) fn unlinked_all(data_dir: &Path) -> io::Result<Vec<(String, PathBuf, Option<String>)>> {
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(Vec::new());
	};
	if !is_container(&root, BY_ID) {
		return Ok(Vec::new());
	}
	let mut linked = HashSet::new();
	for entry in fs::read_dir(&root)? {
		let entry = entry?;
		if entry.file_type()?.is_symlink()
			&& let Some(id) = linked_id(&entry.path())
		{
			linked.insert(id);
		}
	}
	let mut found = Vec::new();
	for entry in fs::read_dir(root.join(BY_ID))? {
		let entry = entry?;
		let Ok(id) = entry.file_name().into_string() else {
			continue;
		};
		if id.parse::<AccountId>().is_err() || !entry.file_type()?.is_dir() || linked.contains(&id)
		{
			continue;
		}
		let recorded = read_record(&entry.path());
		found.push((id, entry.path(), recorded));
	}
	Ok(found)
}

/// The folders that hold mail of `name` without being its own folder: the set
/// aside ones and the ones no link leads to. What traces or purges the name
/// takes them too; a removal takes those of its identifier (see
/// [`detached_of`]).
pub(crate) fn detached(data_dir: &Path, name: &str) -> io::Result<Vec<PathBuf>> {
	let mut folders = aside::asides(data_dir, name)?;
	folders.extend(
		unlinked(data_dir)?
			.into_iter()
			.filter(|(recorded, _)| recorded == name)
			.map(|(_, path)| path),
	);
	Ok(folders)
}

/// Of [`detached`], the folders of the identifier `id`: all that a removal
/// takes, since any other holds the mail of an earlier holder of the name.
pub(crate) fn detached_of(
	data_dir: &Path,
	name: &str,
	id: Option<AccountId>,
) -> io::Result<Vec<PathBuf>> {
	let Some(own) = id.map(|id| id.to_string()) else {
		return Ok(Vec::new());
	};
	let mut folders = detached(data_dir, name)?;
	folders.retain(|folder| {
		folder
			.file_name()
			.and_then(|leaf| leaf.to_str())
			.is_some_and(|leaf| leaf.starts_with(&own))
	});
	Ok(folders)
}

mod aside;
mod container;
mod foreign;
mod handover;
mod holding;
mod left;
mod names;
mod stranded;
mod window;
pub(crate) use foreign::{command_root, drop_link, hold_recorded, link_of_another};
pub(crate) use holding::Folders;
pub(crate) use stranded::{repair, stranded};

#[cfg(test)]
mod case_tests;
#[cfg(test)]
mod deadline_tests;
#[cfg(test)]
mod foreign_tests;
#[cfg(test)]
mod holder_tests;
#[cfg(test)]
mod record_tests;
#[cfg(test)]
mod rollback_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod stranded_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unsettled_tests;
