//! The thread of each stored message of an account (RFC 8621 section 3).
//!
//! A thread id is given when a message is stored, saved, and never changed: a
//! message arriving later does not move an earlier one, and one that links two
//! threads does not merge them. A message joins the thread of the first
//! message it references that the account holds and that has the same base
//! subject, or a thread that already referenced the same ids under that
//! subject, which covers a parent that arrives after its replies. Otherwise it
//! starts a thread named by its own id.
//!
//! Storing a message either requires its thread ([`save`], for what a JMAP
//! client creates) or takes it on a best effort ([`stored`], [`copied`], for
//! delivery and IMAP): a thread that could not be saved then is saved by the
//! next reader ([`Threads::current`]) or the background pass ([`upgrade`]). No
//! reader answers with a thread that is not saved.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use uuid::Uuid;

use crate::storage::MessageCrypto;
use crate::util::blocking::may_block;
use crate::util::path_component::AccountName;

mod cache;
mod disk;
mod keys;
mod log;
mod pending;
mod store;
mod upgrade;
mod wait;

#[cfg(test)]
pub(crate) use store::forget_cache;
pub(crate) use upgrade::upgrade;
pub(crate) use wait::Wait;

/// Compact after a handful of records, for the rest of the test process.
#[cfg(test)]
pub(crate) fn compact_often() {
	store::TEST_SLACK.store(8, std::sync::atomic::Ordering::Relaxed);
}

/// Save the thread of the message `id` being stored, or fail: with `source`,
/// that of the message it copies.
pub(crate) fn save(
	data_dir: &Path,
	account: &str,
	id: Uuid,
	source: Option<Uuid>,
	raw: &[u8],
	crypto: &MessageCrypto,
	wait: &Wait,
) -> io::Result<Uuid> {
	// Messages still without a thread get theirs first, parents before
	// replies.
	let asked = upgrade::Asked {
		given: source,
		reserve: false,
	};
	upgrade::completed(
		data_dir,
		account,
		crypto,
		wait,
		asked,
		|store, _| match source {
			Some(source) => store.inherit(id, source, raw),
			None => store.assign(id, Some(&keys::Keys::of(raw))),
		},
	)
	.map_err(|error| io::Error::new(error.kind(), Unsaved(error)))
}

/// A required thread could not be saved: trying again later may work.
#[derive(Debug, thiserror::Error)]
#[error("could not save the thread of a message: {0}")]
struct Unsaved(io::Error);

/// Whether `error` is [`save`] failing.
pub(crate) fn is_unsaved(error: &io::Error) -> bool {
	error.get_ref().is_some_and(|inner| inner.is::<Unsaved>())
}

/// Mailboxes already warned about.
static WARNED: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

fn warn_once(data_dir: &Path, account: &str, mailbox: &str, error: &io::Error) {
	let key = data_dir.join(account).join(mailbox);
	let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
	if warned.insert(key) {
		tracing::warn!(
			%error,
			account = %crate::log_id::account(account),
			"could not save the thread of a message; it is saved when next asked for"
		);
	}
}

/// Save the thread of the message `id` being stored in `mailbox`. The message
/// is stored whether or not this works.
pub(crate) fn stored(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	id: Uuid,
	raw: &[u8],
	crypto: &MessageCrypto,
) {
	let saved = store::with(data_dir, account, crypto, &Wait::brief(), |store| {
		store.assign(id, Some(&keys::Keys::of(raw)))
	});
	if let Err(error) = saved {
		warn_once(data_dir, account, mailbox, &error);
	}
}

/// Take back the thread saved for `id`, a message that was not stored, so no
/// record is left for it. A failure is logged; the record then goes at a
/// later compaction.
pub(crate) fn forget(data_dir: &Path, account: &str, crypto: &MessageCrypto, id: Uuid) {
	let forgot = store::with(data_dir, account, crypto, &Wait::brief(), |store| {
		store.forget(id)
	});
	if let Err(error) = forgot {
		tracing::warn!(
			%error,
			account = %crate::log_id::account(account),
			"could not take back the thread of a message that was not stored"
		);
	}
}

/// Keep for the message `id`, a copy of `source` being stored in `mailbox`,
/// the thread of `source`. Called before the copy appears; never waits for
/// the thread lock. A note that cannot be taken leaves the thread of the copy
/// to be worked out from its header, like that of any message without one.
pub(crate) fn copied(data_dir: &Path, account: &str, mailbox: &str, id: Uuid, source: Uuid) {
	let noted = may_block(|| {
		AccountName::new(account)
			.map_err(io::Error::from)
			.and_then(|name| name.root(data_dir))
			.and_then(|root| {
				std::fs::create_dir_all(root.as_path())?;
				// As briefly as a delivery: IMAP COPY holds the admission lock.
				pending::note(&root, id, source, &Wait::brief())
			})
	});
	if let Err(error) = noted {
		warn_once(data_dir, account, mailbox, &error);
	}
}

/// The saved threads of an account.
pub(crate) struct Threads {
	saved: RefCell<HashMap<Uuid, Uuid>>,
	/// The messages still without a thread, when there were more than one
	/// call reads.
	rest: Option<Rest>,
}

/// The messages whose thread is saved when it is asked for.
struct Rest {
	data_dir: PathBuf,
	account: String,
	crypto: MessageCrypto,
	left: RefCell<upgrade::Left>,
	allowed: Cell<usize>,
	/// The wait of the whole call: every message left out shares its budget.
	wait: Wait,
	/// Keeps the account in memory between one message and the next.
	_lease: cache::Lease<'static>,
}

impl Rest {
	/// Save the thread of `id`, if it was left out and the allowance lasts.
	fn save(&self, id: Uuid) -> Option<Uuid> {
		if self.allowed.get() == 0 {
			return None;
		}
		let (path, source) = {
			let mut left = self.left.borrow_mut();
			(left.paths.remove(&id)?, left.copies.get(&id).copied())
		};
		self.allowed.set(self.allowed.get() - 1);
		// A copy takes the thread of its source, so that one goes first.
		if let Some(source) = source {
			self.save(source);
		}
		let keys = match may_block(|| disk::read(&self.data_dir, &path, &self.crypto)) {
			Ok(raw) => Some(keys::Keys::of(&raw)),
			Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
			Err(_) => None,
		};
		store::with(
			&self.data_dir,
			&self.account,
			&self.crypto,
			&self.wait,
			|store| store.assign(id, keys.as_ref()),
		)
		.inspect_err(|error| warn_unread(&self.account, error))
		.ok()
	}
}

fn warn_unread(account: &str, error: &io::Error) {
	tracing::warn!(
		%error,
		account = %crate::log_id::account(account),
		"could not read the threads of an account"
	);
}

impl Threads {
	/// The threads of the account. Every message it holds has one saved,
	/// unless more lacked one than one call reads: those left get theirs when
	/// [`Threads::of`] asks, up to the same total, or from a later call.
	pub(crate) fn current(
		data_dir: &Path,
		account: &str,
		crypto: &MessageCrypto,
	) -> io::Result<Self> {
		let root = AccountName::new(account)?.root(data_dir)?;
		if !root.is_dir() {
			return Ok(Self {
				saved: RefCell::default(),
				rest: None,
			});
		}
		let wait = Wait::default();
		let asked = upgrade::Asked {
			given: None,
			reserve: true,
		};
		let (saved, left) =
			upgrade::completed(data_dir, account, crypto, &wait, asked, |store, left| {
				Ok((store.all(), left))
			})
			.inspect_err(|error| warn_unread(account, error))?;
		let rest = (!left.paths.is_empty()).then(|| Rest {
			data_dir: data_dir.to_path_buf(),
			account: account.to_string(),
			crypto: crypto.clone(),
			left: RefCell::new(left),
			allowed: Cell::new(wait.messages()),
			_lease: cache::CACHES.lease(root.as_path()),
			wait,
		});
		Ok(Self {
			saved: RefCell::new(saved),
			rest,
		})
	}

	/// The saved thread of `id`, also of a message that no longer exists. A
	/// message that was left without one gets it now. `None` for an id no
	/// thread is saved for.
	pub(crate) fn of(&self, id: Uuid) -> Option<Uuid> {
		let saved = self.saved.borrow().get(&id).copied();
		saved.or_else(|| {
			let thread = self.rest.as_ref()?.save(id)?;
			self.saved.borrow_mut().insert(id, thread);
			Some(thread)
		})
	}
}

#[cfg(test)]
mod tests;
