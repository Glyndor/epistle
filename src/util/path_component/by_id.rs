//! Where the directory of an account is.
//!
//! The directory of an account that holds an identifier is
//! `accounts/by-id/<identifier>`, and `accounts/<name>` is a link to it, so
//! that the folder does not depend on the name. An account that was not moved
//! keeps the real directory `accounts/<name>`. That one shape of link, a
//! relative `by-id/<uuid>`, is the only link followed here: any other link at
//! an account name is refused as before.
//!
//! `by-id` is a plain account name in a data directory whose folders were
//! never moved. It stands for the folders of all accounts only once the mark
//! is in it, and from then on it is no account.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError, RwLock};

use super::AccountName;
use crate::util::account_rule::has_uuid_shape;
use crate::util::path_containment::{contained, contained_child, contained_subdir};

/// The directory of `accounts/` that holds the folders named by identifier.
pub(crate) const BY_ID: &str = "by-id";

/// The file that marks `accounts/by-id` as that directory and not as the
/// folder of an account of the same name.
pub(crate) const CONTAINER_MARK: &str = ".by-id";

/// The file inside a moved folder that holds the name it is linked from, so
/// that a link that is missing can be made again.
pub(crate) const NAME_RECORD: &str = ".account-name";

/// The longest name record read.
const MAX_RECORD: u64 = 256;

/// The name a record holds, when it is whole and can be an account.
pub(crate) fn read_name_record(record: impl Read) -> Option<String> {
	let mut text = String::new();
	record.take(MAX_RECORD).read_to_string(&mut text).ok()?;
	let name = text.strip_suffix('\n')?;
	(AccountName::new(name).is_ok() && name != BY_ID).then(|| name.to_string())
}

/// What follows the identifier in the name of a folder set aside from it.
pub(crate) const ASIDE: &str = ".aside-";

/// Whether `name` is the directory of the moved folders in `accounts`. A name
/// that differs from it in case is another directory, unless the file system
/// ignores case and both names reach the same one.
pub(crate) fn is_container(accounts: &Path, name: &str) -> bool {
	name.eq_ignore_ascii_case(BY_ID)
		&& std::fs::symlink_metadata(accounts.join(BY_ID).join(CONTAINER_MARK))
			.is_ok_and(|meta| meta.is_file())
		&& (name == BY_ID || same_entry(&accounts.join(name), &accounts.join(BY_ID)))
}

fn same_entry(one: &Path, other: &Path) -> bool {
	use std::os::unix::fs::MetadataExt;
	let identity = |path: &Path| std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino()));
	matches!((identity(one), identity(other)), (Ok(one), Ok(other)) if one == other)
}

/// The identifier `link` leads to, when it is the link of a moved account.
pub(crate) fn linked_id(link: &Path) -> Option<String> {
	let target = std::fs::read_link(link).ok()?;
	let mut parts = target.components();
	match (parts.next(), parts.next(), parts.next()) {
		(Some(Component::Normal(dir)), Some(Component::Normal(id)), None) if dir == BY_ID => id
			.to_str()
			.filter(|id| has_uuid_shape(id))
			.map(str::to_string),
		_ => None,
	}
}

/// Whether `path` is the link of a moved account: a link of that shape that
/// sits directly in an `accounts` directory.
pub(crate) fn is_account_link(path: &Path) -> bool {
	path.parent()
		.and_then(Path::file_name)
		.is_some_and(|dir| dir == "accounts")
		&& linked_id(path).is_some()
}

fn not_an_account() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"the name is the directory of the account folders, not an account",
	)
}

/// What holds the data of the account `name` under the resolved directory
/// `accounts`: the folder its link leads to, or else whatever is at
/// `accounts/<name>`, a link of another shape included, so that a caller that
/// deletes sees it.
pub(crate) fn account_entry(accounts: &Path, name: &str) -> io::Result<PathBuf> {
	let child = contained_child(accounts, name)?;
	if let Some(id) = linked_id(&child) {
		return contained_child(&contained_subdir(accounts, BY_ID)?, &id);
	}
	if is_container(accounts, name) {
		return Err(not_an_account());
	}
	Ok(child)
}

/// The identifier of each account name, per canonical data directory, as the
/// server that serves it holds them now. It mirrors the account store in
/// memory, so that a path is judged without reading the store.
static HELD: LazyLock<RwLock<HashMap<PathBuf, HashMap<String, String>>>> =
	LazyLock::new(Default::default);

/// The links already reported, so that a refused account is logged once.
static REPORTED: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

/// From now on a link of an account under `data_dir` is followed only to the
/// identifier `ids` gives its name, in this process. Every call replaces what
/// the one before gave. A process that never calls it, a command for one,
/// follows every link.
pub(crate) fn hold_identifiers(data_dir: &Path, ids: impl Iterator<Item = (String, String)>) {
	let data = data_dir
		.canonicalize()
		.unwrap_or_else(|_| data_dir.to_path_buf());
	HELD.write()
		.unwrap_or_else(PoisonError::into_inner)
		.insert(data, ids.collect());
}

/// Whether `accounts`, a resolved directory, is the one of the data directory
/// `data` now. It is asked at each look up, so that an `accounts` that is made,
/// or becomes a link, after the identifiers were given is still theirs.
fn holds_accounts_of(data: &Path, accounts: &Path) -> bool {
	data.join("accounts")
		.canonicalize()
		.is_ok_and(|own| own == accounts)
}

/// Whether `held` refuses the link of `name` in `accounts`, which leads to
/// `id`. A process that holds no identifiers follows every link. One that does
/// refuses a link it holds nothing to judge by.
pub(super) fn refuses(
	held: &HashMap<PathBuf, HashMap<String, String>>,
	accounts: &Path,
	name: &str,
	id: &str,
) -> bool {
	let mut own = held
		.iter()
		.filter(|(data, _)| holds_accounts_of(data, accounts))
		.peekable();
	if own.peek().is_none() {
		return !held.is_empty();
	}
	own.any(|(_, ids)| ids.get(name).is_none_or(|held| held != id))
}

/// Whether the link of `name`, which leads to `id`, is held to be the one of
/// another holder of the name, or of no account.
fn of_another_holder(accounts: &Path, name: &str, id: &str) -> bool {
	let Ok(accounts) = accounts.canonicalize() else {
		return true;
	};
	let held = HELD.read().unwrap_or_else(PoisonError::into_inner);
	// The unit tests share one process, each with a data directory of its own:
	// what one of them holds says nothing about the links of another.
	if cfg!(test) && !held.keys().any(|data| holds_accounts_of(data, &accounts)) {
		return false;
	}
	refuses(&held, &accounts, name, id)
}

fn refused(accounts: &Path, name: &str) -> io::Error {
	if REPORTED
		.lock()
		.unwrap_or_else(PoisonError::into_inner)
		.insert(accounts.join(name))
	{
		tracing::error!(
			account = %crate::log_id::account(name),
			"the account folder link leads to the folder of another identifier; the account is refused until the link is repaired: see `epistle status`"
		);
	}
	io::Error::new(
		io::ErrorKind::PermissionDenied,
		"the link of the account leads to the folder of another identifier, so it is not served",
	)
}

/// The account folders of [`account_folders`] that may be served: without the
/// linked ones that [`account_directory`] would refuse.
pub(crate) fn served_folders(
	data_dir: &Path,
	accounts: &Path,
) -> io::Result<Vec<(String, PathBuf)>> {
	let mut found = account_folders(data_dir, accounts)?;
	found.retain(|(name, _)| {
		linked_id(&accounts.join(name)).is_none_or(|id| !of_another_holder(accounts, name, &id))
	});
	Ok(found)
}

/// The directory of the account `name` under the resolved directory
/// `accounts`, which may not exist yet. A link that is not the one of a moved
/// account is refused, and so is one that leads to the folder of an identifier
/// the account does not hold (see [`hold_identifiers`]).
pub(crate) fn account_directory(accounts: &Path, name: &str) -> io::Result<PathBuf> {
	let child = contained_child(accounts, name)?;
	if let Some(id) = linked_id(&child) {
		if of_another_holder(accounts, name, &id) {
			return Err(refused(accounts, name));
		}
		return contained_subdir(&contained_subdir(accounts, BY_ID)?, &id);
	}
	if is_container(accounts, name) {
		return Err(not_an_account());
	}
	contained_subdir(accounts, name)
}

/// The account directories that `accounts`, under `data_dir`, holds: each
/// account name with its directory, once, whether it was moved or not. A
/// directory that cannot be listed is the error of the listing.
pub(crate) fn account_folders(
	data_dir: &Path,
	accounts: &Path,
) -> io::Result<Vec<(String, PathBuf)>> {
	let mut entries = crate::util::fs_walk::rooted::read_dir(data_dir, accounts)?;
	let mut found = Vec::new();
	for entry in entries.by_ref().flatten() {
		if !entry.file_type()?.is_dir() {
			continue;
		}
		let path = entry.path();
		let Ok(name) = entry.file_name().into_string() else {
			continue;
		};
		if path.parent().is_some_and(|dir| is_container(dir, &name)) {
			continue;
		}
		found.push((name, path));
	}
	for link in entries.links() {
		let (Some(dir), Some(name)) = (link.parent(), link.file_name().and_then(|n| n.to_str()))
		else {
			continue;
		};
		let Some(id) = linked_id(link) else {
			continue;
		};
		let folder = dir.join(BY_ID).join(id);
		if std::fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir()) {
			found.push((name.to_string(), folder));
		}
	}
	Ok(found)
}

/// Take away the emptied folder of the moved account `name` and its link, so
/// that the next holder of the name starts with neither. An account that was
/// not moved is left as it is.
pub(crate) fn unlink_account(data_dir: &Path, name: &str) -> io::Result<()> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	let link = contained_child(&accounts, name)?;
	let Some(id) = linked_id(&link) else {
		return Ok(());
	};
	match std::fs::remove_dir(accounts.join(BY_ID).join(id)) {
		Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
		_ => {}
	}
	std::fs::remove_file(link)
}
