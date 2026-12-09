//! The evidence service the server holds: what the mail paths call to
//! record an acceptance or an outcome, and the gate that holds
//! transactional mail while the evidence does not verify.
//!
//! The retention policy is read again on [`EvidenceService::reload`], and
//! whenever `policy.json` is no longer the file that was read (one `stat`
//! per question, see `stamp`): the rules of an account that was removed do
//! not outlive the account in a copy in memory. A policy that cannot be read
//! is reported, and while it stays so no retention is given:
//! [`EvidenceService::retention`] fails, so that a message is not accepted
//! under a lesser rule than the one the file holds and the copy that rule
//! promised is never lost. The last good rules of the server and of the
//! tenants stay in memory, those of single accounts do not (a rule that may
//! have been removed is not applied to whoever holds the name now); the file
//! reading again lifts the refusal.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use uuid::Uuid;

use super::MailClass;
use super::chain::Chain;
use super::policy::Policy;
use super::record::{
	Abandoned, Accepted, Entry, Outcome, OutcomeKind, Retention, RetentionMode, TlsSummary,
	bounded, sha256, to_hex,
};
use crate::storage::MessageCrypto;

mod stamp;
use stamp::Stamp;

/// The directory of kept messages, under the evidence root.
pub const MESSAGES_DIR: &str = "messages";
/// The evidence directory, under the data directory.
pub const EVIDENCE_DIR: &str = "evidence";

/// The evidence root of the server whose data directory is `data_dir`.
pub fn root_of(data_dir: &Path) -> PathBuf {
	data_dir.join(EVIDENCE_DIR)
}

/// What an acceptance is about.
#[derive(Debug, Clone, Copy)]
pub struct Submitted<'a> {
	/// The queue id.
	pub spool_id: Uuid,
	/// The submitting account.
	pub account: &'a str,
	/// The identifier of the account, when it holds one.
	pub account_id: Option<crate::directory_store::AccountId>,
	/// The class granted.
	pub class: MailClass,
	/// The envelope sender.
	pub from: &'a str,
	/// The envelope recipients.
	pub recipients: &'a [String],
	/// The exact bytes handed to the queue.
	pub data: &'a [u8],
}

/// One recipient outcome to record.
#[derive(Debug, Clone)]
pub struct Delivery<'a> {
	/// The queue id.
	pub spool_id: Uuid,
	/// The class of the message.
	pub class: MailClass,
	/// The recipient.
	pub recipient: &'a str,
	/// What happened.
	pub result: OutcomeKind,
	/// The attempt, from one.
	pub attempt: u32,
	/// The receiving server.
	pub remote: Option<&'a str>,
	/// Its reply.
	pub reply: Option<&'a str>,
	/// The TLS session.
	pub tls: Option<TlsSummary>,
	/// Whether DANE authenticated the server.
	pub dane: bool,
	/// The MTA-STS mode of the recipient domain.
	pub mta_sts: Option<&'a str>,
	/// Days to keep the record.
	pub retain_days: u32,
	/// The account that sent the message, when known: the outcome counts
	/// toward its share of the day if it was not paid for when accepted.
	pub account: Option<&'a str>,
}

/// How long one clean verification keeps the gate open: three ticks of
/// the evidence tasks. Past it, with no newer verification, mail is held.
pub const GATE_FRESH: std::time::Duration = std::time::Duration::from_secs(900);
/// Why mail is held before the first verification.
pub const NOT_VERIFIED_YET: &str = "the evidence has not been verified since the start";

/// The transactional gate: closed until a verification opens it, and only
/// for [`GATE_FRESH`]. It lives in memory only; no file can open it.
#[derive(Debug)]
struct Gate {
	reason: Option<String>,
	open_until: std::time::Instant,
}

/// The policy in force and why it could not be read again, when it could
/// not: held together so that a reader sees one state, never the rules of a
/// failed read next to the absence of its error.
#[derive(Debug)]
struct Loaded {
	policy: Policy,
	error: Option<String>,
}

/// The server's evidence service.
#[derive(Debug)]
pub struct EvidenceService {
	root: PathBuf,
	chain: Chain,
	tenants: Vec<(String, Vec<String>)>,
	policy: RwLock<Loaded>,
	/// What `policy.json` was when `policy` was read from it.
	policy_stamp: Mutex<Stamp>,
	gate: RwLock<Gate>,
	crypto: MessageCrypto,
	quota: super::quota::Quota,
	/// Held while this service lives: it is what tells a command that a
	/// server is running, and so that its last word about the clock is live.
	_alive: Option<std::fs::File>,
}

/// The server lock, tried again for a moment when a command is looking at it
/// at that very instant (its look takes the lock shared for as long as it
/// takes), and not when another server really holds it.
fn take_server_lock(root: &Path) -> std::io::Result<std::fs::File> {
	let mut tries = 0;
	loop {
		match super::chain::hold_server_lock(root) {
			Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && tries < 20 => {
				tries += 1;
				std::thread::sleep(std::time::Duration::from_millis(10));
			}
			other => return other,
		}
	}
}

impl EvidenceService {
	/// Open the service under `data_dir/evidence`. `tenants` are the
	/// configured tenants (name, domains). A policy that cannot be read
	/// refuses to open: there is no last good policy yet.
	///
	/// A server already running on the same directory, or a lock that cannot
	/// be taken, refuses to open: without the lock no command would believe
	/// this server's word about the clock, and a second server would write to
	/// the same log unnoticed.
	pub fn open(
		data_dir: &Path,
		tenants: Vec<(String, Vec<String>)>,
		crypto: MessageCrypto,
	) -> std::io::Result<Self> {
		Self::open_taking(data_dir, tenants, crypto, true)
	}

	/// [`EvidenceService::open`] for a test that opens the same directory
	/// again while the first service is alive: a lock already held is not an
	/// error.
	#[cfg(test)]
	pub(crate) fn open_again(
		data_dir: &Path,
		tenants: Vec<(String, Vec<String>)>,
		crypto: MessageCrypto,
	) -> std::io::Result<Self> {
		Self::open_taking(data_dir, tenants, crypto, false)
	}

	fn open_taking(
		data_dir: &Path,
		tenants: Vec<(String, Vec<String>)>,
		crypto: MessageCrypto,
		strict: bool,
	) -> std::io::Result<Self> {
		let root = root_of(data_dir);
		let chain = Chain::open(&root)?;
		// Stamped before it is read: a change in between is read at the next
		// question.
		let stamp = Stamp::of(&root);
		let policy = super::policy::load(&root)?;
		let quota = super::quota::Quota::start(&root, super::quota::Limits::default());
		// After the log is read, so that this start is judged by the log alone and
		// not by the word of a server that has just stopped.
		let alive = match take_server_lock(&root) {
			Ok(lock) => Some(lock),
			Err(_) if !strict => None,
			Err(error) => return Err(error),
		};
		Ok(EvidenceService {
			root,
			chain,
			tenants,
			policy: RwLock::new(Loaded {
				policy,
				error: None,
			}),
			policy_stamp: Mutex::new(stamp),
			gate: RwLock::new(Gate {
				reason: Some(NOT_VERIFIED_YET.into()),
				open_until: std::time::Instant::now(),
			}),
			crypto,
			quota,
			_alive: alive,
		})
	}

	/// The same service with other daily limits, for tests.
	#[cfg(test)]
	pub(crate) fn with_limits(mut self, limits: super::quota::Limits) -> Self {
		self.quota = super::quota::Quota::start(&self.root, limits);
		self
	}

	/// Which daily limit is near or reached, when one is.
	pub fn quota_warning(&self) -> Option<String> {
		self.quota.warning(self.today())
	}

	fn today(&self) -> super::day::Day {
		super::day::Day::of_epoch(self.chain.time().read().time)
	}

	/// The evidence root.
	pub fn root(&self) -> &Path {
		&self.root
	}

	/// The time reference the log is stamped from, for whatever else must
	/// act on the time (the sweeper, the queue) without trusting the raw
	/// wall clock.
	pub fn time(&self) -> std::sync::Arc<super::timeref::TimeRef> {
		self.chain.time()
	}

	/// Note that the server is stopping cleanly, so the next start can tell
	/// the length of the stop from a clock that jumped. Written only when the
	/// clock is believed now: an explanation made from a time nobody agrees
	/// with would explain nothing.
	pub fn record_clean_stop(&self) {
		let reading = self.chain.time().read();
		if reading.sound
			&& let Err(error) = super::timeref::stop::record(
				&self.root,
				reading.time,
				super::timeref::stop::current_boot_id().as_deref(),
			) {
			tracing::warn!(%error, "could not record the clean shutdown time");
		}
	}

	/// Read the policy again. On failure no retention is given until it reads
	/// again (see [`EvidenceService::retention`]); the last good rules of the
	/// server and of the tenants stay in memory, the rules of single accounts
	/// do not (the file may be unreadable because they were removed), and the
	/// error is kept for `epistle status`.
	pub fn reload(&self) {
		let stamp = Stamp::of(&self.root);
		match super::policy::load(&self.root) {
			Ok(policy) => {
				if let Ok(mut current) = self.policy.write() {
					*current = Loaded {
						policy,
						error: None,
					};
				}
			}
			Err(error) => {
				tracing::warn!(
					%error,
					"evidence policy unreadable; no message is accepted until it reads again"
				);
				if let Ok(mut current) = self.policy.write() {
					current
						.policy
						.rules
						.retain(|rule| !matches!(rule.scope, super::policy::Scope::Account(_)));
					current.error = Some(error.to_string());
				}
			}
		}
		if let Ok(mut seen) = self.policy_stamp.lock() {
			*seen = stamp;
		}
	}

	/// Read the policy again when the file is not the one that was read, so
	/// that a rule removed from it stops applying at once and not at the next
	/// periodic reload.
	fn refresh_policy(&self) {
		let now = Stamp::of(&self.root);
		let unchanged = self
			.policy_stamp
			.lock()
			.is_ok_and(|seen| seen.unchanged_since(now));
		if !unchanged {
			self.reload();
		}
	}

	/// Why the policy could not be reloaded, when it could not.
	pub fn policy_error(&self) -> Option<String> {
		self.policy
			.read()
			.ok()
			.and_then(|current| current.error.clone())
	}

	/// Hold transactional mail for `reason`, or release it with `None`
	/// for [`GATE_FRESH`]: the outcome of a verification that just ran.
	pub fn set_gate(&self, reason: Option<String>) {
		self.set_gate_for(reason, GATE_FRESH);
	}

	/// [`set_gate`](Self::set_gate), released for `fresh` only.
	pub(crate) fn set_gate_for(&self, reason: Option<String>, fresh: std::time::Duration) {
		if let Ok(mut gate) = self.gate.write() {
			*gate = Gate {
				reason,
				open_until: std::time::Instant::now() + fresh,
			};
		}
	}

	/// Why transactional mail is held, when it is: a break, no verification
	/// yet, or none recent enough (the tasks stopped or hang).
	pub fn held(&self) -> Option<String> {
		// A poisoned lock holds the mail: the gate fails closed.
		match self.gate.read() {
			Ok(gate) => match &gate.reason {
				Some(reason) => Some(reason.clone()),
				None if std::time::Instant::now() >= gate.open_until => Some(format!(
					"the evidence has not been verified in the last {} minutes",
					GATE_FRESH.as_secs() / 60
				)),
				None => None,
			},
			Err(_) => Some("the evidence gate is unavailable".into()),
		}
	}

	/// The tenant whose domains include the domain of `address`.
	pub fn tenant_of(&self, address: &str) -> Option<String> {
		let domain = address.rsplit_once('@')?.1.to_ascii_lowercase();
		self.tenants
			.iter()
			.find(|(_, domains)| {
				domains
					.iter()
					.any(|owned| owned.eq_ignore_ascii_case(&domain))
			})
			.map(|(name, _)| name.clone())
	}

	/// The retention for `class` mail from `account` sending as `from`, or
	/// `None` when no evidence is kept. It fails while the policy cannot be
	/// read (or its lock is poisoned): the answer would be a lesser rule than
	/// the one in the file, and what a message was not kept as cannot be
	/// kept afterwards. The caller refuses or retries.
	///
	/// The account is named by its name and by the identifier it holds now:
	/// a rule written for another account of the same name does not apply to
	/// this one.
	pub fn retention(
		&self,
		account: &str,
		from: &str,
		class: MailClass,
	) -> std::io::Result<Option<Retention>> {
		let tenant = self.tenant_of(from);
		self.refresh_policy();
		let current = self
			.policy
			.read()
			.map_err(|_| std::io::Error::other("the evidence policy is unavailable"))?;
		if let Some(error) = &current.error {
			return Err(std::io::Error::other(format!(
				"the evidence policy cannot be read: {error}"
			)));
		}
		let account_id = crate::directory_store::current_id(account);
		Ok(current
			.policy
			.retention((account, account_id), tenant.as_deref(), class))
	}

	/// Record the acceptance of `submitted` under `retention`: the message
	/// first when it is kept in full, then the record, synced before this
	/// returns.
	pub fn accept(&self, submitted: &Submitted<'_>, retention: Retention) -> std::io::Result<()> {
		let kept_bytes = match retention.mode {
			RetentionMode::Full => submitted.data.len() as u64,
			_ => 0,
		};
		// One client's flood must not make the verification of the whole log
		// so long that every tenant's mail is held. The room is reserved with
		// the check; it goes back if nothing was written.
		let reservation = self.quota.reserve(
			submitted.account,
			submitted.spool_id,
			(submitted.recipients.len() as u64, kept_bytes),
			self.today(),
		)?;
		let kept = match retention.mode {
			RetentionMode::Full => match self.keep_message(submitted, retention) {
				Ok(path) => Some(path),
				Err(error) => {
					self.release(reservation);
					return Err(error);
				}
			},
			_ => None,
		};
		let header = |name: &str| {
			crate::smtp::trace::header_values(submitted.data, name)
				.into_iter()
				.next()
				.map(|value| bounded(&value))
		};
		let accepted = Accepted {
			spool_id: submitted.spool_id,
			account: bounded(submitted.account),
			account_id: submitted.account_id,
			tenant: self.tenant_of(&crate::dmarc::author::sole_address(
				submitted.data,
				submitted.from,
			)),
			class: submitted.class,
			from: bounded(submitted.from),
			recipients: submitted.recipients.iter().map(|r| bounded(r)).collect(),
			message_id: header("message-id"),
			date: header("date"),
			subject: header("subject"),
			sha256: to_hex(&sha256(submitted.data)),
			size: submitted.data.len() as u64,
			retention,
		};
		if let Err(error) = self.chain.append(Entry::Accepted(accepted)) {
			// Nothing refers to the bytes of a message that was refused: they
			// must not stay for the whole retention, one copy per retry. But
			// only a failure that wrote nothing says so: when the record may
			// be on disk the bytes stay, and the sweeper decides.
			if !super::chain::Unconfirmed::is(&error) {
				if let Some(kept) = kept {
					let _ = std::fs::remove_file(kept);
				}
				self.release(reservation);
			}
			return Err(error);
		}
		Ok(())
	}

	/// Record that the acceptance of `spool_id` never reached the queue.
	pub fn abandon(&self, spool_id: Uuid, reason: &str) -> std::io::Result<()> {
		self.abandon_for(None, spool_id, reason)
	}

	/// [`abandon`](Self::abandon), counted to `account` when it is known.
	pub fn abandon_for(
		&self,
		account: Option<&str>,
		spool_id: Uuid,
		reason: &str,
	) -> std::io::Result<()> {
		self.chain.append(Entry::Abandoned(Abandoned {
			spool_id,
			reason: bounded(reason),
			retain_days: super::policy::DEFAULT_DAYS,
			recipients: Vec::new(),
		}))?;
		self.quota.ended(account, spool_id, self.today());
		Ok(())
	}

	/// Give back what an acceptance reserved when nothing was written.
	fn release(&self, reservation: super::quota::Reservation) {
		self.quota.release(reservation);
	}

	/// Count a record that is a fact (an outcome, an abandonment): never
	/// refused.
	fn count_fact(&self, account: Option<&str>, spool_id: Uuid) {
		self.quota.fact(account, spool_id, self.today());
	}

	/// Record one recipient outcome.
	pub fn outcome(&self, delivery: &Delivery<'_>) -> std::io::Result<()> {
		self.chain.append(Entry::Outcome(Outcome {
			spool_id: delivery.spool_id,
			class: delivery.class,
			recipient: bounded(delivery.recipient),
			result: delivery.result,
			attempt: delivery.attempt,
			remote: delivery.remote.map(bounded),
			reply: delivery.reply.map(bounded),
			tls: delivery.tls.clone(),
			dane: delivery.dane,
			mta_sts: delivery.mta_sts.map(bounded),
			retain_days: delivery.retain_days,
		}))?;
		self.count_fact(delivery.account, delivery.spool_id);
		Ok(())
	}

	/// Keep the exact bytes, sealed under the at-rest key when one is set,
	/// in `messages/<day>/<days>/<id>.eml`, so the sweeper can drop a whole
	/// directory once its retention has passed.
	fn keep_message(
		&self,
		submitted: &Submitted<'_>,
		retention: Retention,
	) -> std::io::Result<PathBuf> {
		let day = super::day::Day::of_epoch(self.chain.time().read().time);
		let dir = self
			.root
			.join(MESSAGES_DIR)
			.join(day.name())
			.join(retention.days.to_string());
		super::chain::create_private_dir(&dir)?;
		let sealed = self
			.crypto
			.encode_with_aad(submitted.data, submitted.spool_id.as_bytes())?;
		let path = dir.join(format!("{}.eml", submitted.spool_id));
		crate::storage::write_secret(&path, &sealed)?;
		Ok(path)
	}
}

#[cfg(test)]
mod tests;

/// At start-up, before submissions are taken: record `abandoned` for every
/// entry a crash left staged with evidence, then discard the staged files.
/// Returns how many entries were reconciled. At most 10 000 per call.
pub fn reconcile(
	spool: &crate::storage::FsSpool,
	service: &EvidenceService,
) -> std::io::Result<usize> {
	// A rewrite of an envelope that was cut short leaves a temporary copy of a
	// message that is queued: it is removed without any evidence record.
	spool.sweep_envelope_rewrites()?;
	let leftovers = spool.leftovers(10_000)?;
	for leftover in &leftovers {
		if leftover.evidence {
			service.abandon(
				leftover.id,
				"the server stopped before the message was queued",
			)?;
		}
		spool.discard_leftover(leftover.id)?;
	}
	Ok(leftovers.len())
}
