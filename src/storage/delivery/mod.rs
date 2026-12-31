//! Local delivery: accepted inbound messages land in account mailboxes.

mod io;
mod lists;
mod policy;
mod released;
mod reports;
mod trace;

pub(crate) use io::sync_up_to;
pub use trace::Redirect;
pub(super) use trace::forwarded_copy;
mod vacation;

use std::fs;
use std::path::PathBuf;

use uuid::Uuid;

use crate::directory_store::DirectoryHandle;
use crate::imap::changelog::{Change, Op};
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MessageSink, SinkError};
use crate::util::blocking::may_block;

use crate::util::path_component::{AccountName, FixedDir, MessageExt, message_file};
use crate::util::path_containment::{contained, contained_child};

use super::crypto::MessageCrypto;
use super::spool::write_sync;

/// Forward only while a message has crossed at most this many hops. A loop
/// re-injects the message each round, accruing `Received:` headers; stopping
/// well under RFC 5321's 100-hop ceiling breaks a forwarding loop early.
pub(super) const MAX_FORWARD_HOPS: usize = 25;

/// Count the `Received:` header lines in a raw message (its hop count).
pub(super) fn received_hops(data: &[u8]) -> usize {
	let head_end = data
		.windows(4)
		.position(|w| w == b"\r\n\r\n")
		.unwrap_or(data.len());
	let head = &data[..head_end];
	head.split(|&b| b == b'\n')
		.filter(|line| {
			let line = line.strip_suffix(b"\r").unwrap_or(line);
			line.len() >= 9 && line[..9].eq_ignore_ascii_case(b"Received:")
		})
		.count()
}

/// What local delivery produced: redirects for the caller to queue, the
/// envelope recipients that were not stored and why, and the addresses whose
/// delivery was refused as a forwarding loop.
#[derive(Debug, Default)]
pub struct Delivered {
	/// Expanded final addresses whose local copy did not fit.
	pub over_quota: Vec<String>,
	/// Those of `over_quota` whose sender is sent no report: the copy a
	/// Sieve `reject` of an unverified sender keeps in Junk did not fit.
	pub unanswered: Vec<String>,
	pub redirects: Vec<Redirect>,
	/// The envelope recipients that were not stored, each with what refused
	/// them. A recipient that reached no refused account is stored.
	pub refused: Vec<Refusal>,
	/// Autoresponses (e.g. Sieve vacation) to queue to the outbound spool.
	pub replies: Vec<AcceptedMessage>,
	/// Final addresses the message had already been delivered to and would
	/// have been forwarded from again: nothing was stored or forwarded for
	/// them, and the caller bounces them with 5.4.6.
	pub looped: Vec<String>,
}

/// The envelope recipients that reached one account and were not stored
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
	/// The envelope recipients that reached the account, spelled as the
	/// envelope spelled them.
	pub recipients: Vec<String>,
	/// The reason the account's Sieve `reject` gave, which a failure report
	/// carries when one is sent; `None` when the mailbox was full.
	pub reason: Option<String>,
}

/// Delivers messages into `data_dir/accounts/<account>/new/`, one crash-safe
/// copy per distinct recipient account.
#[derive(Debug)]
pub struct LocalDelivery {
	data_dir: PathBuf,
	directory: DirectoryHandle,
	crypto: MessageCrypto,
	quota: crate::smtp::quota::MailboxQuota,
	metrics: Option<std::sync::Arc<crate::metrics::Metrics>>,
	fbl: Option<crate::reports::fbl::Fbl>,
	folders: std::sync::Arc<crate::imap::special_use::FolderPolicy>,
	/// Where forwarded copies may go and how many may be sent; `None`
	/// forwards without either check.
	forwarding: Option<std::sync::Arc<crate::forwarding::Guard>>,
}

impl LocalDelivery {
	/// Create a local delivery sink rooted at `data_dir` with no at-rest
	/// encryption. The encrypting variant is [`LocalDelivery::new_with_crypto`].
	pub fn new(data_dir: &std::path::Path, directory: DirectoryHandle) -> std::io::Result<Self> {
		Self::new_with_crypto(data_dir, directory, MessageCrypto::disabled())
	}

	/// Create a local delivery sink rooted at `data_dir`, encrypting stored
	/// message (`.eml`) files through `crypto`. Creates the accounts directory
	/// eagerly so an unwritable data_dir fails at startup, not on first delivery.
	pub fn new_with_crypto(
		data_dir: &std::path::Path,
		directory: DirectoryHandle,
		crypto: MessageCrypto,
	) -> std::io::Result<Self> {
		fs::create_dir_all(contained(data_dir, &data_dir.join("accounts"))?)?;
		Ok(LocalDelivery {
			data_dir: data_dir.to_path_buf(),
			directory,
			quota: crate::smtp::quota::MailboxQuota::on_disk(
				data_dir.to_path_buf(),
				crypto.clone(),
				crate::imap::session::DEFAULT_QUOTA_BYTES,
			),
			crypto,
			metrics: None,
			fbl: None,
			folders: std::sync::Arc::default(),
			forwarding: None,
		})
	}

	/// Set the default quota for every local delivery path using this store.
	pub fn with_quota(mut self, default_bytes: u64) -> Self {
		self.quota = crate::smtp::quota::MailboxQuota::on_disk(
			self.data_dir.clone(),
			self.crypto.clone(),
			default_bytes,
		);
		self
	}

	/// Deliver by the operator's folder policy: the names of the folders a
	/// new account starts with, and one spam folder or two.
	pub fn with_folders(
		mut self,
		folders: std::sync::Arc<crate::imap::special_use::FolderPolicy>,
	) -> Self {
		self.folders = folders;
		self
	}

	/// Attach a metrics handle so the report-ingest hook can count
	/// ingested and dropped reports. Builder pattern so the default
	/// constructor stays unchanged for every existing call site.
	pub fn with_metrics(mut self, metrics: std::sync::Arc<crate::metrics::Metrics>) -> Self {
		self.metrics = Some(metrics);
		self
	}

	/// Hold every forward, Sieve redirect and vacation reply to `guard`:
	/// its policy of where they may go and its limits on how many.
	pub fn with_forwarding(mut self, guard: std::sync::Arc<crate::forwarding::Guard>) -> Self {
		self.forwarding = Some(guard);
		self
	}

	/// Read the spam complaints delivered to the feedback-loop mailbox of
	/// `fbl` and suppress the complainant. `None` leaves that mailbox an
	/// ordinary one.
	pub fn with_fbl(mut self, fbl: Option<crate::reports::fbl::Fbl>) -> Self {
		self.fbl = fbl;
		self
	}

	/// Resolve recipients to their distinct accounts, each with the address
	/// its copy is delivered as (the first one when several recipients reach
	/// the same account) and the `List-*` headers of the list its delivery
	/// belongs to, when that delivery went through one.
	fn accounts_for(&self, message: &AcceptedMessage) -> Result<lists::Recipients, SinkError> {
		lists::accounts_for(&self.directory.current(), message)
	}

	fn store_copy(
		&self,
		account: &str,
		mailbox: Option<&str>,
		data: &[u8],
		flags: &[String],
		released: Option<Uuid>,
	) -> Result<Uuid, SinkError> {
		// The wait for the admission lock and the write under it hand the
		// runtime worker over.
		may_block(|| -> Result<Uuid, SinkError> {
			let lock = self.quota.delivery_lock(account);
			let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
			// The recipient was resolved before this lock: the account may have
			// been removed since, and its mailbox must not be written again.
			if self.directory.current().addresses_for(account).is_empty() {
				return Err(SinkError::Unavailable(format!(
					"account {account} no longer exists"
				)));
			}
			// A held submission released again finds the copy it stored before,
			// which takes no room a second time and is left as it is.
			let id = match released {
				Some(held) => {
					let (id, stored) = self
						.released_copy(held, account, mailbox)
						.map_err(|error| SinkError::Unavailable(error.to_string()))?;
					if stored {
						return Ok(id);
					}
					id
				}
				None => Uuid::now_v7(),
			};
			// Each final copy includes its trace and list headers. Published bytes
			// remain visible to the next admission even when a later step fails.
			if self
				.quota
				.would_overflow(&self.directory.current(), account, data.len() as u64)
			{
				return Err(SinkError::MailboxFull(account.to_string()));
			}
			let stored = self
				.deliver_to_account(account, mailbox, data, flags, id)
				.map_err(|error| SinkError::Unavailable(error.to_string()))?;
			// The SMTP admission checks read the usage of the store for a few
			// seconds: they count what this process has just stored.
			self.quota.note_stored(account, data.len() as u64);
			Ok(stored)
		})
	}

	fn deliver_to_account(
		&self,
		account: &str,
		mailbox: Option<&str>,
		data: &[u8],
		flags: &[String],
		id: Uuid,
	) -> std::io::Result<Uuid> {
		let account = AccountName::new(account)?;
		let account_dir = account.root(&self.data_dir)?;
		if !account_dir.child(FixedDir::New)?.is_dir() {
			crate::imap::mailbox::ensure_defaults_with(
				&self.data_dir,
				account.as_str(),
				&self.folders,
			)?;
		}
		let (target, base) = self.mailbox_base(&account, mailbox)?;
		let mailbox = target.as_deref();
		let tmp_dir = contained_child(&base, "tmp")?;
		let new_dir = contained_child(&base, "new")?;
		// A Sieve `fileinto` may name a folder that does not exist yet; it is
		// created like an IMAP CREATE, with its missing superiors, and the
		// creation is journalled there.
		if let Some(name) = mailbox
			&& !new_dir.is_dir()
			&& let Err(error) = crate::imap::mailbox::create(&self.data_dir, account.as_str(), name)
			&& !new_dir.is_dir()
		{
			return Err(error);
		}
		fs::create_dir_all(&tmp_dir)?;
		fs::create_dir_all(&new_dir)?;

		let tmp_path = message_file(&tmp_dir, id, MessageExt::Eml)?;
		write_sync(
			&tmp_path,
			&self.crypto.encode_for_account(account.as_str(), data)?,
		)?;
		// imap4flags: persist the Sieve-assigned flags as the IMAP sidecar
		// before the rename that makes the message visible.
		let sidecar = io::write_flag_sidecar(&new_dir, id, flags);
		// Before the rename too, so no reader finds the message without it.
		crate::imap::threads::stored(
			&self.data_dir,
			account.as_str(),
			mailbox.unwrap_or("INBOX"),
			id,
			data,
			&self.crypto,
		);
		// The mod-sequence is stamped under the mailbox lock that the rename runs
		// under, so a client that asks CHANGEDSINCE sees the message as changed.
		let moved = crate::imap::modseq::publish_new(&self.data_dir, &new_dir, id, || {
			fs::rename(&tmp_path, message_file(&new_dir, id, MessageExt::Eml)?)
		});
		if let Err(error) = moved {
			if let Some(path) = sidecar {
				let _ = fs::remove_file(path);
			}
			return Err(error);
		}
		let name = mailbox.unwrap_or("INBOX");
		let changes = [
			Change::email(Op::Created, id),
			Change::mailbox(Op::Updated, name),
		];
		crate::imap::changelog::note(account_dir.as_path(), &changes);
		// After the journal: the message is visible from the rename, whether
		// or not the sync that makes it durable succeeds. The stamp and the
		// counter are made durable with the directory.
		crate::util::fs_walk::rooted_write::sync_deferred(&self.data_dir, &new_dir)?;
		io::sync_up_to(&new_dir, &self.data_dir)?;
		// Queued for the search index once durable. The indexer runs later; a
		// failed queue write never fails delivery.
		crate::search::queue::enqueue_for_account(&self.data_dir, account.as_str(), name, id);
		Ok(id)
	}

	/// Deliver one copy per recipient account into `mailbox` (a named folder),
	/// or INBOX when `None`. The mailbox name must pass `is_safe_mailbox`.
	/// Returns the redirect addresses requested by users' Sieve filters, for
	/// the caller to queue (this sink has no outbound spool).
	pub fn deliver_routed(
		&self,
		message: &AcceptedMessage,
		mailbox: Option<&str>,
	) -> Result<Delivered, SinkError> {
		self.deliver_routed_as(message, mailbox, None)
	}

	/// [`deliver_routed`](Self::deliver_routed) for the release of the held
	/// submission `released`, if it is one: each copy is named after it, and
	/// one that is already there is not stored again.
	pub(super) fn deliver_routed_as(
		&self,
		message: &AcceptedMessage,
		mailbox: Option<&str>,
		released: Option<Uuid>,
	) -> Result<Delivered, SinkError> {
		crate::smtp::trace::refuse_padded_headers(&message.data, self.metrics.as_deref())?;
		if let Some(name) = mailbox
			&& !io::is_safe_mailbox(name)
		{
			return Err(SinkError::Unavailable(format!(
				"unsafe mailbox name {name:?}"
			)));
		}
		let accounts = self.accounts_for(message)?;
		if accounts.is_empty() {
			return Err(SinkError::Unavailable("no recipient accounts".into()));
		}
		let mut delivered = Delivered::default();
		let mut listed = lists::ListedCopies::new(message);
		let mut refused = 0;
		let mut stored = 0;
		let mut unanswered_in: Vec<&str> = Vec::new();
		for (account, reach) in &accounts {
			// Mailing list: the copies of the accounts the list reaches
			// carry that list's `List-*` headers; every other copy is the
			// message as it came.
			let one = match self.deliver_for_account(
				account,
				reach,
				listed.for_list(reach.list.as_ref()),
				(mailbox, released),
				&mut stored,
			) {
				Ok(one) => one,
				Err(SinkError::MailboxFull(_)) => {
					// A full alias member is skipped; other members still receive
					// their copies, and the routing sink reports the full address.
					delivered.over_quota.push(reach.delivered_to.clone());
					delivered.refused.push(Refusal {
						recipients: reach.envelope.clone(),
						reason: None,
					});
					refused += 1;
					continue;
				}
				Err(error) => return Err(error),
			};
			// An account whose own copy did not fit counts as refused.
			refused += usize::from(!one.unanswered.is_empty());
			unanswered_in.extend((!one.unanswered.is_empty()).then_some(account.as_str()));
			delivered.over_quota.extend(one.over_quota);
			delivered.unanswered.extend(one.unanswered);
			delivered.redirects.extend(one.redirects);
			delivered.refused.extend(one.refused);
			delivered.replies.extend(one.replies);
			delivered.looped.extend(one.looped);
		}
		if refused == accounts.len() && stored == 0 {
			return Err(io::refused_all(&delivered, &unanswered_in));
		}
		// A copy that is neither stored nor reported (a full Junk folder for an
		// unverified sender) must not end in success: the answer is a temporary
		// failure for the whole message, so that the sender tries again. The
		// copies stored beside it are then stored again on that try: a duplicate
		// is preferred to a copy that is lost.
		if !unanswered_in.is_empty() {
			return Err(io::not_kept(&unanswered_in));
		}
		// Report-ingest hook: fires after normal delivery, never affects
		// outcome, and reads the message once however many recipients are report
		// mailboxes.
		reports::ingest_for_recipients(
			&self.data_dir,
			&self.directory,
			self.metrics.as_ref(),
			message,
		);
		if let Some(fbl) = &self.fbl {
			reports::process_fbl(fbl, &self.data_dir, &self.directory, &self.metrics, message);
		}
		Ok(delivered)
	}

	/// Deliver one message to one account. An explicit `hint` mailbox (an
	/// admin rule or a security quarantine) takes precedence; otherwise the
	/// account's Sieve filter, if any, decides. With no filter the message
	/// lands in INBOX. Returns any redirect addresses the filter requested.
	fn deliver_for_account(
		&self,
		account: &str,
		reach: &lists::Reach,
		message: &AcceptedMessage,
		(hint, released): (Option<&str>, Option<Uuid>),
		stored_copies: &mut usize,
	) -> Result<Delivered, SinkError> {
		let lists::Reach {
			delivered_to,
			aliases,
			envelope,
			..
		} = reach;
		let stored = trace::final_copy(&message.reverse_path, delivered_to, aliases, &message.data);
		let data = &stored;
		let mut store = |mailbox: Option<&str>, flags: &[String]| {
			self.store_copy(account, mailbox, data, flags, released)?;
			*stored_copies += 1;
			Ok::<(), SinkError>(())
		};
		if let Some(mailbox) = hint {
			store(Some(mailbox), &[])?;
			return Ok(Delivered::default());
		}
		// An account whose sending is off sends nothing on its own either: no
		// forward, no Sieve redirect or reject, no vacation reply. What would
		// have gone out is dropped and the message is kept in the mailbox.
		// So does the mail that reached an address of a domain that only
		// receives: nothing leaves as that domain.
		let directory = self.directory.current();
		let may_send = directory.can_send(account) && directory.address_may_send(delivered_to);
		// Admin-configured external forwarding, independent of the user filter.
		let (forwards, keep_local) = if may_send {
			self.account_forwards(account, message)
		} else {
			(Vec::new(), true)
		};
		let (forwards, mut held_back) = self.permitted_forwards(account, delivered_to, forwards);
		let Some(mut outcome) = self.sieve_outcome(account, message, envelope) else {
			if let Some(looped) = trace::forwarding_loop(message, delivered_to, &forwards) {
				return Ok(looped);
			}
			let (forwards, limited) = self.within_forward_limits(account, delivered_to, forwards);
			held_back |= limited;
			// No filter (or it failed to compile): normal INBOX delivery, unless
			// the account forwards with keep_local = false (pure forwarding). A
			// forward that was held back keeps the message here instead.
			if keep_local || forwards.is_empty() || held_back {
				store(None, &[])?;
			}
			return Ok(Delivered {
				redirects: trace::redirects(forwards, delivered_to),
				replies: may_send
					.then(|| self.vacation_autoreply(account, delivered_to, message, None))
					.flatten()
					.and_then(|reply| self.permitted_reply(account, delivered_to, reply))
					.into_iter()
					.collect(),
				..Delivered::default()
			});
		};
		if !may_send {
			if !outcome.redirects.is_empty() || outcome.reject.is_some() {
				// The filter meant the message to go elsewhere or be refused;
				// neither can happen, so it is kept rather than lost.
				outcome.keep = true;
			}
			outcome.redirects.clear();
			outcome.reject = None;
		}
		// reject/ereject: refuse without delivering. The reason goes back to the
		// sender only when that sender may be answered (`reject_reportable`);
		// otherwise nothing is sent and the message is kept in Junk. A bounce
		// (null sender) is refused the same way, but never answered.
		if let Some(reason) = outcome.reject {
			if message.reverse_path.is_empty()
				|| self.reject_reportable(account, delivered_to, message)
			{
				return Ok(Delivered {
					refused: vec![Refusal {
						recipients: envelope.clone(),
						reason: Some(reason),
					}],
					..Delivered::default()
				});
			}
			// A full Junk folder refuses the copy as a full mailbox does: the
			// other recipients keep their copies, and a verified sender is told
			// of this one, so that the message is not sent again to them.
			// Nothing is ever sent to one that is not verified.
			match store(Some("Junk"), &outcome.flags) {
				Err(SinkError::MailboxFull(_)) if !message.sender_verified => {
					if self.may_say("sieve-reject-junk-full", account) {
						tracing::warn!(
							account = %crate::log_id::account(account),
							"a Sieve reject was not reported and its copy did not fit in Junk: the copy was refused for a full mailbox, and nothing is sent to its sender"
						);
					}
					return Ok(Delivered {
						over_quota: vec![delivered_to.clone()],
						unanswered: vec![delivered_to.clone()],
						refused: vec![Refusal {
							recipients: envelope.clone(),
							reason: None,
						}],
						..Delivered::default()
					});
				}
				stored => stored?,
			}
			if self.may_say("sieve-reject-unreported", account) {
				tracing::warn!(
					account = %crate::log_id::account(account),
					"a Sieve reject was not reported: its sender is not verified or the forwarding limit is spent; the message was kept in Junk"
				);
			}
			return Ok(Delivered::default());
		}
		// Never redirect a bounce (null sender): that risks mail loops.
		// Account-level forwards are additive to the user's filter; local
		// storage follows the filter (keep_local governs only the no-filter case).
		// Nor one that has crossed too many hops: a chain of accounts that
		// redirect to each other ends here, as a chain of forwards does.
		let requested = if message.reverse_path.is_empty() {
			Vec::new()
		} else if received_hops(&message.data) > MAX_FORWARD_HOPS {
			if !outcome.redirects.is_empty() && self.may_say("sieve-redirect-hops", account) {
				tracing::warn!(
					account = %crate::log_id::account(account),
					"a Sieve redirect was not forwarded: the message has crossed too many hops"
				);
			}
			held_back |= !outcome.redirects.is_empty();
			Vec::new()
		} else {
			outcome.redirects
		};
		let (redirects, unusable) = trace::deliverable(requested);
		let (mut redirects, refused) = self.permitted_forwards(account, delivered_to, redirects);
		held_back |= refused;
		// A `redirect` to something that is not an address fails, and a failed
		// action is a run-time error: the message is kept (RFC 5228
		// section 2.10.6) and not lost behind a redirect that never happened.
		let mut keep = outcome.keep || held_back;
		if unusable > 0 {
			if self.may_say("sieve-redirect-address", account) {
				tracing::warn!(
					account = %crate::log_id::account(account),
					unusable,
					"a Sieve redirect names something that is not an address; the message was kept"
				);
			}
			keep = true;
		}
		redirects.extend(forwards);
		if let Some(looped) = trace::forwarding_loop(message, delivered_to, &redirects) {
			return Ok(looped);
		}
		let (redirects, limited) = self.within_forward_limits(account, delivered_to, redirects);
		keep |= limited;
		// A folder is one folder however many names reach it.
		let mut folders: Vec<Option<String>> = Vec::new();
		for folder in outcome.fileinto.iter().map(|name| io::sieve_mailbox(name)) {
			if !folders.contains(&folder) {
				folders.push(folder);
			}
		}
		// A fileinto that cannot be carried out is a run-time error, which
		// falls back to the implicit keep (RFC 5228 §2.10.6) instead of
		// dropping the message. With the `mailbox` extension (RFC 5490
		// §3.2) `:create` also creates a missing folder first; this
		// project's prior behavior already auto-creates folders, so the
		// tag is observed by the validator but the delivery path treats
		// both cases the same.
		let mut kept = keep || folders.iter().any(Option::is_none);
		if kept {
			store(
				None,
				outcome.keep_flags.as_deref().unwrap_or(&outcome.flags),
			)?;
		}
		for folder in folders.iter().flatten() {
			if !io::mailbox_exists(&self.data_dir, account, folder) {
				// Past the account's limit no folder is made: the message is
				// kept in INBOX instead, never lost and never filed nowhere.
				if !io::create_mailbox_within_limit(&self.data_dir, account, folder) {
					if self.may_say("sieve-folder", account) {
						tracing::warn!(
							account = %crate::log_id::account(account),
							limit = io::MAX_AUTO_FOLDERS,
							"a Sieve fileinto cannot make its folder (past the account's limit, too deep, or no lock); the message was kept"
						);
					}
					if !kept {
						store(
							None,
							outcome.keep_flags.as_deref().unwrap_or(&outcome.flags),
						)?;
						kept = true;
					}
					continue;
				}
			}
			store(
				Some(folder),
				io::copy_flags(
					&outcome.fileinto,
					&outcome.fileinto_flags,
					&outcome.flags,
					Some(folder),
				),
			)?;
		}
		// vacation (RFC 5230, RFC 8621 section 8): an autoresponse alongside
		// normal delivery, from the JMAP setting or the Sieve action.
		let replies = may_send
			.then(|| {
				self.vacation_autoreply(account, delivered_to, message, outcome.vacation.as_ref())
			})
			.flatten()
			.and_then(|reply| self.permitted_reply(account, delivered_to, reply))
			.into_iter()
			.collect();
		Ok(Delivered {
			redirects: trace::redirects(redirects, delivered_to),
			refused: Vec::new(),
			replies,
			looped: Vec::new(),
			over_quota: Vec::new(),
			unanswered: Vec::new(),
		})
	}
}

impl MessageSink for LocalDelivery {
	fn deliver(&self, message: AcceptedMessage) -> Result<(), SinkError> {
		// Standalone local delivery has no outbound spool; redirects are dropped.
		self.deliver_routed(&message, None).map(|_| ())
	}
}

#[cfg(test)]
mod tests;
