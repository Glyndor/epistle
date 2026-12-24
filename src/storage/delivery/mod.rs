//! Local delivery: accepted inbound messages land in account mailboxes.

mod io;
mod lists;
mod policy;
mod reports;
mod trace;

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

use crate::util::path_component::{AccountName, FixedDir, MailboxName, MessageExt, message_file};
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

/// What local delivery produced: redirects for the caller to queue, a
/// Sieve reject reason to bounce (if any), and the addresses whose delivery
/// was refused as a forwarding loop.
#[derive(Debug, Default)]
pub struct Delivered {
	/// Expanded final addresses whose local copy did not fit.
	pub over_quota: Vec<String>,
	pub redirects: Vec<Redirect>,
	pub reject: Option<String>,
	/// Autoresponses (e.g. Sieve vacation) to queue to the outbound spool.
	pub replies: Vec<AcceptedMessage>,
	/// Final addresses the message had already been delivered to and would
	/// have been forwarded from again: nothing was stored or forwarded for
	/// them, and the caller bounces them with 5.4.6.
	pub looped: Vec<String>,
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
	) -> Result<Uuid, SinkError> {
		let lock = self.quota.delivery_lock(account);
		let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
		// The recipient was resolved before this lock: the account may have
		// been removed since, and its mailbox must not be written again.
		if self.directory.current().addresses_for(account).is_empty() {
			return Err(SinkError::Unavailable(format!(
				"account {account} no longer exists"
			)));
		}
		// Each final copy includes its trace and list headers. Published bytes
		// remain visible to the next admission even when a later step fails.
		if self
			.quota
			.would_overflow(&self.directory.current(), account, data.len() as u64)
		{
			return Err(SinkError::MailboxFull(account.to_string()));
		}
		self.deliver_to_account(account, mailbox, data, flags)
			.map_err(|error| SinkError::Unavailable(error.to_string()))
	}

	fn deliver_to_account(
		&self,
		account: &str,
		mailbox: Option<&str>,
		data: &[u8],
		flags: &[String],
	) -> std::io::Result<Uuid> {
		let id = Uuid::now_v7();
		let account = AccountName::new(account)?;
		let account_dir = account.root(&self.data_dir)?;
		if !account_dir.child(FixedDir::New)?.is_dir() {
			crate::imap::mailbox::ensure_defaults_with(
				&self.data_dir,
				account.as_str(),
				&self.folders,
			)?;
		}
		let target = mailbox.map(|name| {
			self.folders
				.delivery_target(&self.data_dir, account.as_str(), name)
		});
		let mailbox = target.as_deref();
		// INBOX is the account root; named mailboxes live under folders/.
		let base = match mailbox {
			Some(name) => MailboxName::new(name)?
				.folder_dir(&account, &self.data_dir)?
				.unwrap_or_else(|| account_dir.as_path().to_path_buf()),
			None => account_dir.as_path().to_path_buf(),
		};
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
		if let Err(error) = fs::rename(&tmp_path, message_file(&new_dir, id, MessageExt::Eml)?) {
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
		// or not the sync that makes it durable succeeds.
		io::sync_up_to(&new_dir, &self.data_dir)?;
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
		for (account, (delivered_to, list, aliases)) in &accounts {
			// Mailing list: the copies of the accounts the list reaches
			// carry that list's `List-*` headers; every other copy is the
			// message as it came.
			let one = match self.deliver_for_account(
				account,
				delivered_to,
				aliases,
				listed.for_list(list.as_ref()),
				mailbox,
				&mut stored,
			) {
				Ok(one) => one,
				Err(SinkError::MailboxFull(_)) => {
					// A full alias member is skipped; other members still receive
					// their copies, and the routing sink reports the full address.
					delivered.over_quota.push(delivered_to.clone());
					refused += 1;
					continue;
				}
				Err(error) => return Err(error),
			};
			delivered.redirects.extend(one.redirects);
			delivered.reject = delivered.reject.or(one.reject);
			delivered.replies.extend(one.replies);
			delivered.looped.extend(one.looped);
		}
		if refused == accounts.len() && stored == 0 {
			return Err(SinkError::MailboxFull(delivered.over_quota[0].clone()));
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
		delivered_to: &str,
		aliases: &[String],
		message: &AcceptedMessage,
		hint: Option<&str>,
		stored_copies: &mut usize,
	) -> Result<Delivered, SinkError> {
		let stored = trace::final_copy(&message.reverse_path, delivered_to, aliases, &message.data);
		let data = &stored;
		let mut store = |mailbox: Option<&str>, flags: &[String]| {
			self.store_copy(account, mailbox, data, flags)?;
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
		let Some(mut outcome) = self.sieve_outcome(account, message) else {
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
		// reject/ereject: refuse without delivering; the caller bounces the
		// reason to a non-null sender.
		if let Some(reason) = outcome.reject {
			let reject = (!message.reverse_path.is_empty()).then_some(reason);
			return Ok(Delivered {
				reject,
				..Delivered::default()
			});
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
			store(None, &outcome.flags)?;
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
						store(None, &outcome.flags)?;
						kept = true;
					}
					continue;
				}
			}
			store(Some(folder), &outcome.flags)?;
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
			reject: None,
			replies,
			looped: Vec::new(),
			over_quota: Vec::new(),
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
