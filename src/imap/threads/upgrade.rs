//! Threads for the messages that have none: mail stored before threads were
//! saved, and mail whose thread could not be saved when it was stored.
//!
//! A message is taken after the ones it references, whatever their dates say,
//! so the thread is named by the first of the conversation. Each record is
//! saved on its own, so a pass that is stopped goes on where it left off.
//!
//! Listing, reading and planning happen without the thread lock; under it the
//! records are checked again and the missing ones appended. A request for one
//! message's thread reads at most [`PASS`] messages and leaves the rest. The
//! background pass reads every account it is given, a batch at a time, and
//! nothing is listed while the message directories look as they did when
//! nothing was missing.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use super::disk::{self, Marks};
use super::keys::Keys;
use super::store::{self, Store, Wait};
use crate::imap::session::thread_references::msgid::Key;
use crate::storage::MessageCrypto;
use crate::util::blocking::may_block;
use crate::util::fs_walk::rooted_write;
use crate::util::path_component::{AccountName, AccountRoot};

/// The most messages one request for threads reads, and the allowance a new
/// [`Wait`] starts with. The background pass has no such limit.
pub(super) const PASS: usize = 500;

/// Messages the background pass reads or saves between two pauses, and the
/// pause itself: delivery and the listeners share the disk with the pass.
pub(super) const BATCH: usize = 50;
const PAUSE: Duration = Duration::from_millis(5);

/// The file that names the accounts whose threads an earlier pass saved in
/// full, one per line as `<folder id> <name>`: a start does not read an
/// account again while its folder still has that id. A line without the id
/// (written by an earlier build) does not count as finished.
const FINISHED: &str = "threads-upgraded";

struct Missing {
	id: Uuid,
	arrived: SystemTime,
	/// `None` for a message that cannot be read or decrypted.
	keys: Option<Keys>,
}

fn arrived(path: &Path) -> SystemTime {
	std::fs::metadata(path)
		.and_then(|found| found.modified())
		.unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Read what decides the thread of each of the `messages`, which have none,
/// and put them in the order they are saved in. A message that cannot be read
/// gets a thread too, one of its own.
fn plan<'a>(
	root: &AccountRoot,
	messages: impl Iterator<Item = (&'a Uuid, &'a PathBuf)>,
	copies: &HashMap<Uuid, Uuid>,
	crypto: &MessageCrypto,
	stop: &AtomicBool,
) -> Vec<(Uuid, Option<Keys>)> {
	let mut read = 0;
	let mut missing: Vec<Missing> = messages
		.take_while(|_| !stop.load(Ordering::Relaxed))
		.filter_map(|(id, path)| {
			read += 1;
			if read % BATCH == 0 {
				std::thread::sleep(PAUSE);
			}
			let keys = match disk::read(root.data_dir(), path, crypto) {
				Ok(raw) => Some(Keys::of(&raw)),
				// Removed or moved since the listing: there is no message.
				Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
				Err(_) => None,
			};
			Some(Missing {
				id: *id,
				arrived: arrived(path),
				keys,
			})
		})
		.collect();
	missing.sort_by_key(|message| (message.arrived, message.id));
	parents_first(missing, copies)
}

/// Each message after the ones it references and the one it is a copy of; a
/// loop of references is cut where it is first met. Arrival order otherwise.
fn parents_first(missing: Vec<Missing>, copies: &HashMap<Uuid, Uuid>) -> Vec<(Uuid, Option<Keys>)> {
	let by_id: HashMap<Uuid, usize> = missing.iter().map(|m| m.id).zip(0..).collect();
	let mut by_key: HashMap<Key, usize> = HashMap::new();
	for (index, message) in missing.iter().enumerate() {
		if let Some(own) = message.keys.as_ref().and_then(|keys| keys.own) {
			by_key.entry(own).or_insert(index);
		}
	}
	let parents: Vec<Vec<usize>> = missing
		.iter()
		.map(|message| {
			let copied = copies.get(&message.id).and_then(|id| by_id.get(id));
			let referenced = message.keys.iter().flat_map(|keys| &keys.references);
			referenced
				.filter_map(|key| by_key.get(key))
				.chain(copied)
				.copied()
				.collect()
		})
		.collect();
	let mut seen = vec![false; missing.len()];
	let mut order = Vec::with_capacity(missing.len());
	for start in 0..missing.len() {
		if seen[start] {
			continue;
		}
		seen[start] = true;
		let mut path = vec![(start, 0)];
		while let Some(&mut (node, ref mut next)) = path.last_mut() {
			match parents[node].get(*next) {
				Some(&parent) => {
					*next += 1;
					if !seen[parent] {
						seen[parent] = true;
						path.push((parent, 0));
					}
				}
				None => {
					path.pop();
					order.push(node);
				}
			}
		}
	}
	let mut missing: Vec<Option<Missing>> = missing.into_iter().map(Some).collect();
	order
		.into_iter()
		.filter_map(|index| missing[index].take())
		.map(|message| (message.id, message.keys))
		.collect()
}

/// The messages a call leaves without a thread.
#[derive(Default)]
pub(super) struct Left {
	pub(super) paths: HashMap<Uuid, PathBuf>,
	/// The noted copies among them, each with its source.
	pub(super) copies: HashMap<Uuid, Uuid>,
}

/// What a call asks of the pass over the messages without a thread.
#[derive(Default)]
pub(super) struct Asked {
	/// A message whose thread the call needs.
	pub(super) given: Option<Uuid>,
	/// Keep half of the allowance for messages named later, when there are
	/// more without a thread than it covers.
	pub(super) reserve: bool,
}

/// What was read without the lock.
struct Pass {
	messages: Vec<(Uuid, Option<Keys>)>,
	stored: disk::Stored,
	left: Left,
}

/// List the messages and plan those without a thread: all of them when the
/// allowance of `wait` covers them, else the given one and the oldest.
fn read(
	root: &AccountRoot,
	recorded: &HashMap<Uuid, Uuid>,
	copies: HashMap<Uuid, Uuid>,
	crypto: &MessageCrypto,
	wait: &Wait,
	asked: &Asked,
) -> Pass {
	let stored = disk::walk(root);
	let mut missing: Vec<(SystemTime, Uuid)> = stored
		.messages
		.iter()
		.filter(|(id, _)| !recorded.contains_key(id))
		.map(|(id, path)| (arrived(path), *id))
		.collect();
	missing.sort_unstable();
	let allowed = wait.messages();
	let take = if missing.len() <= allowed || !asked.reserve {
		allowed.min(missing.len())
	} else {
		allowed / 2
	};
	let lacks = |id: &Uuid| !recorded.contains_key(id) && stored.messages.contains_key(id);
	let mut chosen: HashSet<Uuid> = HashSet::new();
	for id in asked
		.given
		.into_iter()
		.filter(|id| lacks(id))
		.chain(missing.iter().map(|(_, id)| *id))
	{
		if chosen.len() >= take {
			break;
		}
		// A copy takes the thread of its source, so that comes along.
		chosen.extend(copies.get(&id).copied().filter(|source| lacks(source)));
		chosen.insert(id);
	}
	wait.spend(chosen.len());
	let messages = plan(
		root,
		chosen
			.iter()
			.filter_map(|id| stored.messages.get_key_value(id)),
		&copies,
		crypto,
		&AtomicBool::new(false),
	);
	let paths = missing
		.iter()
		.filter(|(_, id)| !chosen.contains(id))
		.filter_map(|(_, id)| Some((*id, stored.messages.get(id)?.clone())))
		.collect();
	Pass {
		messages,
		stored,
		left: Left { paths, copies },
	}
}

/// Save what was planned. `noted` are the sources of the copies noted before
/// the listing: only those can be judged by it.
fn commit(
	store: &mut Store<'_>,
	pass: &Pass,
	noted: &HashSet<Uuid>,
	marks: Option<Marks>,
) -> io::Result<()> {
	for (id, keys) in &pass.messages {
		store.assign(*id, keys.as_ref())?;
	}
	store.drop_orphans(|source| {
		pass.stored.messages.contains_key(&source) || !noted.contains(&source)
	})?;
	store.fold_copies()?;
	if let Some(marks) = marks
		&& pass.left.paths.is_empty()
		&& pass.stored.failed.is_none()
	{
		store.set_complete(marks);
	}
	Ok(())
}

enum First<T, W> {
	Done(T),
	Missing(HashMap<Uuid, Uuid>, HashMap<Uuid, Uuid>, W),
}

/// Give the messages that lack one their thread, within the allowance of
/// `wait`, then run `work` under the lock with those left out.
pub(super) fn completed<T>(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	wait: &Wait,
	asked: Asked,
	work: impl FnOnce(&mut Store<'_>, Left) -> io::Result<T>,
) -> io::Result<T> {
	let root = AccountName::new(account)?.root(data_dir)?;
	// Taken before the listing: whatever is added after changes them.
	let marks = may_block(|| disk::marks(&root));
	let first = store::with(data_dir, account, crypto, wait, |store| {
		if wait.messages() == 0 || store.is_complete(marks.as_ref()) {
			return Ok(First::Done(work(store, Left::default())?));
		}
		Ok(First::Missing(store.all(), store.copies(), work))
	})?;
	let (recorded, copies, work) = match first {
		First::Done(done) => return Ok(done),
		First::Missing(recorded, copies, work) => (recorded, copies, work),
	};
	let noted: HashSet<Uuid> = copies.values().copied().collect();
	let mut pass = may_block(|| read(&root, &recorded, copies, crypto, wait, &asked));
	drop(recorded);
	store::with(data_dir, account, crypto, wait, |store| {
		commit(store, &pass, &noted, marks)?;
		work(store, std::mem::take(&mut pass.left))
	})
}

/// Upgrade the accounts one after the other, beside delivery, each to its end
/// whatever its size. An account an earlier pass finished is left alone. The
/// pass ends between two messages once `stop` is set, and what it saved stays
/// saved; an account it did not finish is read again by the next start.
pub(crate) fn upgrade(
	data_dir: &Path,
	accounts: &[String],
	crypto: &MessageCrypto,
	stop: &AtomicBool,
) {
	let mut finished = finished(data_dir);
	for account in accounts {
		if stop.load(Ordering::Relaxed) {
			return;
		}
		// Taken before the pass: a folder made again during it is not finished.
		let folder = folder_id(data_dir, account);
		if is_finished(&finished, account, folder.as_deref()) {
			continue;
		}
		match upgrade_at_most(data_dir, account, crypto, usize::MAX, stop) {
			Ok(true) => {
				let Some(folder) = folder else { continue };
				if let Err(error) = mark_finished(data_dir, &mut finished, account, folder) {
					tracing::warn!(%error, "the finished threads of an account could not be recorded");
				}
			}
			// Only `stop` ends the pass of an account early; the next account
			// goes on in every other case.
			Ok(false) if stop.load(Ordering::Relaxed) => return,
			Ok(false) => {}
			Err(error) => tracing::warn!(
				%error,
				account = %crate::log_id::account(account),
				"could not save the threads of stored mail; they are saved when next asked for"
			),
		}
	}
}

/// The id of the folder of `account` now, see [`id_of`].
fn folder_id(data_dir: &Path, account: &str) -> Option<String> {
	let root = AccountName::new(account).ok()?.root(data_dir).ok()?;
	let found = std::fs::metadata(root.as_path()).ok()?;
	let created = found
		.created()
		.ok()
		.and_then(|at| at.duration_since(UNIX_EPOCH).ok());
	Some(id_of(found.ino(), created))
}

/// A folder id: the inode, which a removed folder's inode can be reused for, and
/// the creation time in nanoseconds since the epoch, which tells such a reuse
/// apart. One field without spaces, `<inode>-<nanos>`; the inode alone where the
/// file system gives no creation time.
pub(super) fn id_of(ino: u64, created: Option<Duration>) -> String {
	match created {
		Some(at) => format!("{ino}-{}", at.as_nanos()),
		None => ino.to_string(),
	}
}

/// Whether `account` is finished in the folder with id `folder`. A folder whose
/// id cannot be read is never finished.
pub(super) fn is_finished(
	finished: &HashMap<String, String>,
	account: &str,
	folder: Option<&str>,
) -> bool {
	folder.is_some_and(|folder| finished.get(account).map(String::as_str) == Some(folder))
}

/// The accounts an earlier pass finished, with the folder id each had then.
fn finished(data_dir: &Path) -> HashMap<String, String> {
	std::fs::read_to_string(data_dir.join(FINISHED))
		.map(|text| {
			text.lines()
				.filter_map(|line| {
					let (folder, name) = line.split_once(' ')?;
					Some((name.to_string(), folder.to_string()))
				})
				.collect()
		})
		.unwrap_or_default()
}

/// Record `account` as finished in its folder `folder`, in a file written in
/// one step: the file names every finished account, sorted by name.
fn mark_finished(
	data_dir: &Path,
	finished: &mut HashMap<String, String>,
	account: &str,
	folder: String,
) -> io::Result<()> {
	finished.insert(account.to_string(), folder);
	let mut names: Vec<(&String, &String)> = finished.iter().collect();
	names.sort();
	let text: String = names
		.iter()
		.map(|(name, folder)| format!("{folder} {name}\n"))
		.collect();
	rooted_write::write_atomic(data_dir, &data_dir.join(FINISHED), text.as_bytes())
}

/// Save the threads of at most `limit` messages of `account`, the lock given
/// up between batches. `Ok(true)` when every message that lacked a thread has
/// one now and the walk listed every folder; `Ok(false)` when `limit`, `stop`,
/// a missing directory, a failed listing, or the removal of the account's
/// directory ended the pass first.
pub(super) fn upgrade_at_most(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	limit: usize,
	stop: &AtomicBool,
) -> io::Result<bool> {
	let root = AccountName::new(account)?.root(data_dir)?;
	if !root.is_dir() {
		return Ok(false);
	}
	let (recorded, copies) = store::with(data_dir, account, crypto, &Wait::default(), |store| {
		Ok((store.all(), store.copies()))
	})?;
	// Read without the lock, so delivery does not wait for it.
	let stored = disk::walk(&root);
	let unrecorded = stored
		.messages
		.iter()
		.filter(|(id, _)| !recorded.contains_key(id));
	let mut missing = plan(&root, unrecorded, &copies, crypto, stop);
	if stop.load(Ordering::Relaxed) {
		return Ok(false);
	}
	let complete = missing.len() <= limit && stored.failed.is_none();
	missing.truncate(limit);
	for batch in missing.chunks(BATCH) {
		if !root.is_dir() {
			tracing::info!(
				account = %crate::log_id::account(account),
				"the account was removed during its thread pass; the pass skipped it"
			);
			return Ok(false);
		}
		let stopped = store::with(data_dir, account, crypto, &Wait::default(), |store| {
			for (id, keys) in batch {
				if stop.load(Ordering::Relaxed) {
					return Ok(true);
				}
				store.assign(*id, keys.as_ref())?;
			}
			Ok(false)
		})?;
		if stopped {
			return Ok(false);
		}
		std::thread::sleep(PAUSE);
	}
	Ok(complete)
}
