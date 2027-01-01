//! A folder made under the name of a moved account while its link was missing.
//!
//! Its mailboxes gave out their own UIDs and mod-sequences, so none of its
//! state joins the account folder. It is set aside whole, as
//! `accounts/by-id/<identifier>.aside-<uuid>`, and its messages are then
//! published again into the same mailboxes, where each gets a new UID. A
//! message is moved by one rename, so a start that stops half way goes on at
//! the next one and nothing arrives twice. The folder is removed once only
//! mailbox state is left in it; anything else keeps it where it is. A pass
//! out of time stops between two messages, and the next start goes on there.

use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use super::{AccountId, accounts_dir, handover, read_record, sync, write_record};
use crate::imap::changelog::{Change, Op};
use crate::privdrop::identity::as_owner_of;
use crate::util::mailbox_path::stored_name;
use crate::util::path_component::{
	ASIDE, AccountName, BY_ID, MessageExt, NAME_RECORD, is_container, linked_id, message_file,
};
use crate::util::path_containment::contained_subdir;

#[cfg(test)]
thread_local! {
	/// Test hook: makes [`sync_folder`] fail, as a disk that refuses to sync would.
	pub(crate) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The files of a set aside folder that are state of its mailboxes, not data
/// of the account.
const STATE: &[&str] = &[
	NAME_RECORD,
	"account.id",
	".uidnext",
	".uidvalidity",
	".uidvalidity_last",
	".uidvalidity_lock",
	".mailbox-id",
	".uid_lock",
	".modseqctr",
	".modseq_lock",
	".vanished",
	".index",
	".jmap_changes",
	".jmap_state",
	".jmap_lock",
	".jmap_stale",
	".threads",
	".thread_keys",
	".threads_lock",
	".threads_pending",
	".threads_pending_taken",
	".threads_pending_lock",
];

/// Every set aside folder, with the identifier it was set aside from.
fn all(accounts: &Path) -> io::Result<Vec<(String, PathBuf)>> {
	let mut found = Vec::new();
	if !is_container(accounts, BY_ID) {
		return Ok(found);
	}
	for entry in fs::read_dir(accounts.join(BY_ID))? {
		let entry = entry?;
		if let Ok(name) = entry.file_name().into_string()
			&& let Some((id, _)) = name.split_once(ASIDE)
			&& id.parse::<AccountId>().is_ok()
			&& entry.file_type()?.is_dir()
		{
			found.push((id.to_string(), entry.path()));
		}
	}
	Ok(found)
}

/// The set aside folders of the account `name`: they hold its mail, so what
/// removes or purges the account takes them too.
pub(super) fn asides(data_dir: &Path, name: &str) -> io::Result<Vec<PathBuf>> {
	let Some(accounts) = accounts_dir(data_dir)? else {
		return Ok(Vec::new());
	};
	Ok(all(&accounts)?
		.into_iter()
		.map(|(_, path)| path)
		.filter(|path| read_record(path).as_deref() == Some(name))
		.collect())
}

/// Rename the directory `accounts/<name>` to a set aside folder of `id`. It
/// records its name first, which is how it is found afterwards.
pub(super) fn set_aside(accounts: &Path, id: &str, name: &str) -> io::Result<()> {
	let at = accounts.join(name);
	write_record(&at, name)?;
	let to = format!("{id}{ASIDE}{}", Uuid::now_v7());
	fs::rename(&at, accounts.join(BY_ID).join(&to))?;
	sync(&accounts.join(BY_ID))?;
	sync(accounts)?;
	tracing::warn!(
		account = %crate::log_id::account(name),
		folder = %format!("accounts/{BY_ID}/{to}"),
		"a folder made while the account folder had no link is set aside"
	);
	Ok(())
}

/// Whether [`redeliver`] has anything to do: a set aside folder that only
/// waits to be removed, or whose name still leads where it was set aside from.
pub(super) fn pending(accounts: &Path) -> io::Result<bool> {
	for (id, aside) in all(accounts)? {
		if only_state(&aside)?
			|| read_record(&aside)
				.is_some_and(|name| linked_id(&accounts.join(name)).as_deref() == Some(&id))
		{
			return Ok(true);
		}
	}
	Ok(false)
}

/// Publish the messages of every set aside folder into its account again. A
/// folder that cannot be handed over is kept, and the start goes on. Once
/// `out_of_time` answers yes no further message moves, and the folders that
/// still hold some are counted in the log.
pub(super) fn redeliver(data_dir: &Path, out_of_time: &mut dyn FnMut() -> bool) -> io::Result<()> {
	let Some(accounts) = accounts_dir(data_dir)? else {
		return Ok(());
	};
	let mut left = 0;
	for (id, aside) in all(&accounts)? {
		if out_of_time() {
			left += 1;
			continue;
		}
		match hand_in(data_dir, &accounts, &id, &aside, out_of_time) {
			Ok(true) => {}
			Ok(false) => left += 1,
			Err(error) => {
				let name = read_record(&aside).unwrap_or_default();
				tracing::warn!(
					account = %crate::log_id::account(&name),
					folder = %aside.display(),
					%error,
					"the set aside folder is kept: not all it holds could join the account"
				);
			}
		}
	}
	if left > 0 {
		tracing::warn!(
			left,
			"set aside folders still hold mail after the time this start gives the pass; the next start goes on"
		);
	}
	Ok(())
}

/// Whose the data tree is: the owner of `accounts`, or of the account folder
/// when `accounts` belongs to root. When both answer root, the tree is root's.
pub(super) fn owner_of_the_tree<'a, T>(
	accounts: &'a T,
	account: Option<&'a T>,
	uid: impl Fn(&T) -> u32,
) -> &'a T {
	match account {
		Some(account) if uid(accounts) == 0 && uid(account) != 0 => account,
		_ => accounts,
	}
}

/// [`bring_in`] with the filesystem identity of [`owner_of_the_tree`]: the
/// server user can turn any entry into a link while root works, and that
/// identity gains nothing through one. When the tree is root's nothing is given
/// away, and the work keeps the identity it has.
fn hand_in(
	data_dir: &Path,
	accounts: &Path,
	id: &str,
	aside: &Path,
	out_of_time: &mut dyn FnMut() -> bool,
) -> io::Result<bool> {
	let by_id = accounts.join(BY_ID);
	let tree = fs::symlink_metadata(accounts)?;
	let account = fs::symlink_metadata(by_id.join(id))
		.ok()
		.filter(fs::Metadata::is_dir);
	let like = owner_of_the_tree(&tree, account.as_ref(), MetadataExt::uid);
	// Nothing that another user owns is ever given to root.
	let gives = like.uid() != 0;
	// What root made in either folder could not be changed by the owner. An
	// unprivileged server cannot give it away, and moves what it can.
	for leaf in aside.file_name().into_iter().chain([id.as_ref()]) {
		if gives && let Err(error) = handover::hand_over(&by_id, 2, leaf, like) {
			tracing::debug!(%error, "a folder of the pass keeps its owners");
		}
	}
	let brought = as_owner_of(like, || {
		bring_in(data_dir, accounts, id, aside, out_of_time)
	})
	.and_then(|brought| brought);
	// A start or a rollback as root must leave nothing of its own.
	if gives
		&& account.is_some()
		&& let Err(error) = handover::hand_over(&by_id, 2, id.as_ref(), like)
	{
		if brought.is_ok() {
			return Err(error);
		}
		tracing::warn!(%error, "the account folder keeps its owners");
	}
	brought
}

/// Publish what `aside` holds into the folder of `id`, then remove it. `false`
/// when the time ran out first and `aside` stays.
fn bring_in(
	data_dir: &Path,
	accounts: &Path,
	id: &str,
	aside: &Path,
	out_of_time: &mut dyn FnMut() -> bool,
) -> io::Result<bool> {
	if !only_state(aside)? {
		// Only into the folder it was set aside from: the name may have
		// passed to another account since.
		let name = read_record(aside).ok_or_else(|| io::Error::other("it records no account"))?;
		if linked_id(&accounts.join(&name)).as_deref() != Some(id) {
			return Err(io::Error::other(
				"its name no longer leads to the folder it was set aside from",
			));
		}
		let account = AccountName::new(&name)?;
		let folder = accounts.join(BY_ID).join(id);
		if !fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir()) {
			return Err(io::Error::other("its account folder is missing"));
		}
		let mut cut = false;
		let mut spent = || {
			let spent = out_of_time();
			cut |= spent;
			spent
		};
		let delivered = deliver(data_dir, &account, aside, &folder, &mut spent);
		// Once for the folder, after the last delivery: the copy is not taken
		// as done while the deferred writes of the deliveries are not durable.
		sync_folder(data_dir, &folder)?;
		delivered?;
		if !only_state(aside)? {
			if cut {
				return Ok(false);
			}
			return Err(io::Error::other(
				"it holds more than mail and the state of its mailboxes",
			));
		}
	}
	fs::remove_dir_all(aside)?;
	Ok(true)
}

/// Make the deferred writes made under `folder` durable. Called once per folder,
/// after its last delivery.
fn sync_folder(data_dir: &Path, folder: &Path) -> io::Result<()> {
	#[cfg(test)]
	if FAIL_SYNC.with(std::cell::Cell::get) {
		return Err(io::Error::other("directory sync refused"));
	}
	crate::util::fs_walk::rooted_write::sync_deferred(data_dir, folder)
}

/// Publish the messages of every mailbox of `aside` into the same mailbox of
/// `folder`. Every destination is made and checked before the first file moves,
/// so a refusal leaves `aside` with all it holds.
fn deliver(
	data_dir: &Path,
	account: &AccountName<'_>,
	aside: &Path,
	folder: &Path,
	out_of_time: &mut dyn FnMut() -> bool,
) -> io::Result<()> {
	let moves = sources(aside)?
		.into_iter()
		.map(|(named, messages)| {
			let leaf = named.as_ref().map(|(leaf, _)| leaf.as_str());
			Ok((destination(folder, leaf)?, named, messages))
		})
		.collect::<io::Result<Vec<_>>>()?;
	for (target, named, messages) in moves {
		if named.is_some() && out_of_time() {
			break;
		}
		let name = named.as_ref().map_or("INBOX", |(_, name)| name.as_str());
		mailbox(data_dir, account, &messages, &target, name, out_of_time)?;
	}
	Ok(())
}

/// A mailbox of a set aside folder: the name of its directory under `folders/`
/// and of the mailbox, none for the inbox, and its messages directory.
type Source = (Option<(String, String)>, PathBuf);

/// The mailboxes of `aside` that have a messages directory: the inbox, then
/// each directory of `folders/` that holds a mailbox. No step follows a link:
/// a folder is taken by the type of its entry, `new` and `folders` by
/// [`is_real_dir`].
fn sources(aside: &Path) -> io::Result<Vec<Source>> {
	let mut found = Vec::new();
	let inbox = aside.join("new");
	if is_real_dir(&inbox) {
		found.push((None, inbox));
	}
	let folders = aside.join("folders");
	if !is_real_dir(&folders) {
		return Ok(found);
	}
	for entry in fs::read_dir(folders)? {
		let entry = entry?;
		let Ok(leaf) = entry.file_name().into_string() else {
			continue;
		};
		let Some(name) = stored_name(&leaf) else {
			continue;
		};
		let messages = entry.path().join("new");
		if entry.file_type()?.is_dir() && is_real_dir(&messages) {
			found.push((Some((leaf, name)), messages));
		}
	}
	Ok(found)
}

/// The messages directory of the inbox of the account folder, or of the mailbox
/// in `folders/<leaf>`.
fn destination(folder: &Path, leaf: Option<&str>) -> io::Result<PathBuf> {
	match leaf {
		Some(leaf) => subdir(&subdir(&subdir(folder, "folders")?, leaf)?, "new"),
		None => subdir(folder, "new"),
	}
}

/// The directory `name` of `dir`, made when it is missing. A link or anything
/// else that is no directory at that name is refused: a pass as root must not
/// follow what the server user left there.
fn subdir(dir: &Path, name: &str) -> io::Result<PathBuf> {
	let at = contained_subdir(dir, name)?;
	match fs::create_dir(&at) {
		Err(error) if error.kind() != ErrorKind::AlreadyExists => return Err(error),
		_ => {}
	}
	if !is_real_dir(&at) {
		return Err(io::Error::other(
			"a destination of its mail is no directory",
		));
	}
	Ok(at)
}

/// Whether `path` is a directory itself, not a link to one.
fn is_real_dir(path: &Path) -> bool {
	fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Publish the messages of the directory `messages` into `target`.
fn mailbox(
	data_dir: &Path,
	account: &AccountName<'_>,
	messages: &Path,
	target: &Path,
	name: &str,
	out_of_time: &mut dyn FnMut() -> bool,
) -> io::Result<()> {
	for entry in fs::read_dir(messages)? {
		let entry = entry?;
		let file = entry.file_name();
		let Some(id) = file
			.to_str()
			.and_then(|file| file.strip_suffix(".eml"))
			.and_then(|id| id.parse::<Uuid>().ok())
		else {
			continue;
		};
		let to = message_file(target, id, MessageExt::Eml)?;
		if !entry.file_type()?.is_file() || fs::symlink_metadata(&to).is_ok() {
			continue;
		}
		// Between two messages: none is left with part of its files moved.
		if out_of_time() {
			break;
		}
		// Before the message, so no reader finds it without them.
		for ext in [MessageExt::Flags, MessageExt::Zone, MessageExt::Deleted] {
			match fs::rename(
				message_file(messages, id, ext)?,
				message_file(target, id, ext)?,
			) {
				Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
				_ => {}
			}
		}
		crate::imap::modseq::publish_new(data_dir, target, id, || fs::rename(entry.path(), &to))?;
		crate::imap::mailbox::journal::note(
			data_dir,
			account,
			&[
				Change::email(Op::Created, id),
				Change::mailbox(Op::Updated, name),
			],
		);
	}
	sync(target)
}

/// Whether nothing under `dir` is data of the account.
fn only_state(dir: &Path) -> io::Result<bool> {
	for entry in fs::read_dir(dir)? {
		let entry = entry?;
		let kind = entry.file_type()?;
		let file = entry.file_name();
		let state = file.to_str().is_some_and(|file| {
			STATE.contains(&file) || file.ends_with(".uid") || file.ends_with(".modseq")
		});
		if kind.is_dir() {
			if !only_state(&entry.path())? {
				return Ok(false);
			}
		} else if !kind.is_file() || !state {
			return Ok(false);
		}
	}
	Ok(true)
}
