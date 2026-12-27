//! Session struct, state enum, and constructors.

use std::path::PathBuf;
use std::sync::Arc;

use crate::smtp::directory::Directory;

use super::super::command::NotifyEvent;
use super::auth::PendingAuth;
use super::mailbox::{Flag, Snapshot};

/// Server output produced by one step: complete response lines/literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
	/// Raw bytes to write to the client. Includes any CRLF terminators.
	pub bytes: Vec<u8>,
	/// Whether the connection should be closed after sending `bytes`.
	pub close: bool,
	/// Size of a follow-on literal the client is expected to send (set by
	/// `APPEND`/`REPLACE`; `None` otherwise). When set, the network layer
	/// reads exactly that many bytes before invoking the session again.
	pub collect_literal: Option<usize>,
	/// Size of a non-synchronizing literal whose bytes were sent by the
	/// client even though the server is rejecting the command (RFC 7888
	/// §4). The network layer reads and discards this many bytes so the
	/// payload does not arrive as the next command line. Mutually
	/// exclusive with `collect_literal`: a command either accepts the
	/// literal and stores it, or rejects it and discards it.
	pub discard_literal: Option<usize>,
	/// The octets that must follow a collected literal: CRLF, or `)` CRLF
	/// for the RFC 6855 `UTF8 (~{n})` APPEND data item.
	pub literal_trailer: &'static [u8],
	/// Whether the session is now in the IDLE state; the network layer
	/// expects `DONE` or a 29-minute timeout before resuming the pump.
	pub idle: bool,
	/// Whether the connection should be upgraded to TLS (STARTTLS success).
	pub upgrade_tls: bool,
	/// Whether the connection should start deflating in both directions
	/// (COMPRESS=DEFLATE success). Set only after the tagged OK, which RFC
	/// 4978 §3 requires to travel uncompressed.
	pub compress: bool,
	/// Whether the session is in the middle of a SASL exchange and expects
	/// additional base64 challenge/response bytes from the client.
	pub collect_auth: bool,
}

impl Output {
	pub(super) fn text(text: String) -> Self {
		Output {
			bytes: text.into_bytes(),
			close: false,
			collect_literal: None,
			literal_trailer: b"\r\n",
			discard_literal: None,
			idle: false,
			upgrade_tls: false,
			compress: false,
			collect_auth: false,
		}
	}

	pub(super) fn closing(text: String) -> Self {
		Output {
			close: true,
			..Output::text(text)
		}
	}
}

/// A literal-bearing command (APPEND or REPLACE) awaiting its payload.
pub struct PendingLiteral {
	/// Tag stashed for the tagged completion response once the literal arrives.
	pub tag: String,
	/// Destination mailbox (REPLACE target).
	pub mailbox: String,
	/// Initial flags for the appended message.
	pub flags: Vec<Flag>,
	/// The INTERNALDATE the client asked for; `None` means the arrival time.
	pub date: Option<crate::imap::internal_date::InternalDate>,
	/// For REPLACE only: the selected mailbox to expunge from and the source
	/// message sequence number, resolved when the command was received.
	pub replace: Option<(String, u32)>,
	/// The APPEND data came as a literal8: binary parts are stored base64.
	pub binary: bool,
}

/// A command, other than APPEND or REPLACE, whose arguments carry literals.
/// Its literals are collected one at a time and written into `text` as
/// quoted strings until the line that ends the command arrives.
pub struct PendingCommand {
	/// Tag of the command, for its tagged completion.
	pub tag: String,
	/// The command so far, with each literal as a quoted string.
	pub text: String,
	/// Literals collected so far in this command.
	pub literals: usize,
	/// The first reason the command is refused, reported once it is complete.
	pub refused: Option<&'static str>,
}

/// State of one IMAP connection.
pub enum State {
	/// Pre-auth, tracking failed login attempts.
	NotAuthenticated {
		/// Consecutive failed login attempts; logout / close after three.
		login_failures: u8,
	},
	/// Authenticated but no mailbox selected.
	Authenticated {
		/// The local account name (`directory`-resolved).
		account: String,
	},
	/// A mailbox is currently selected.
	Selected {
		/// The local account name.
		account: String,
		/// The selected mailbox name.
		mailbox: String,
		/// Cached snapshot of the selected mailbox.
		snapshot: Box<Snapshot>,
		/// Whether the selection is read-only (from EXAMINE).
		read_only: bool,
	},
}

/// One IMAP connection's protocol state.
pub struct Session {
	pub(super) hostname: String,
	pub(super) data_dir: PathBuf,
	pub(super) directory: Arc<Directory>,
	pub(super) state: State,
	/// The identifier the account held when it signed in.
	pub(super) signed_in: Option<crate::smtp::directory::SignedIn>,
	pub(super) pending_append: Option<PendingLiteral>,
	/// A command whose arguments carry literals, while they are collected.
	pub(super) pending_command: Option<PendingCommand>,
	/// Literal octets this connection has collected before it signed in.
	pub(super) pre_auth_literal_octets: usize,
	/// UIDONLY (RFC 9586) enabled: sequence-number commands are refused and
	/// responses use UID forms (UIDFETCH, VANISHED).
	pub(super) uidonly: bool,
	/// Revision negotiated for the lifetime of this connection (RFC 9051 Appendix A).
	pub(super) imap4rev2: bool,
	/// A CONDSTORE enabling command (RFC 7162 §3.1) has been seen: untagged
	/// FETCH replies to STORE carry UID and MODSEQ from then on.
	pub(super) condstore: bool,
	/// UTF8=ACCEPT (RFC 6855) enabled: mailbox names cross the wire as UTF-8.
	pub(super) utf8_accept: bool,
	pub(super) idle_tag: Option<String>,
	/// NOTIFY (RFC 5465) events requested for the selected mailbox. `None` means
	/// NOTIFY is not active; an empty set means notifications are explicitly off.
	pub(super) notify_selected: Option<Vec<NotifyEvent>>,
	/// Whether the connection is inside TLS (LOGIN refused outside).
	pub(super) tls_active: bool,
	pub(super) tls_available: bool,
	pub(super) quota_limit_bytes: u64,
	pub(super) pending_auth: Option<PendingAuth>,
	pub(super) scram_nonce: Option<String>,
	pub(super) oauth: Option<Arc<crate::oauth::OauthVerifier>>,
	/// `tls-server-end-point` channel-binding data (server certificate hash)
	/// when known; enables AUTH=SCRAM-SHA-256-PLUS.
	pub(super) cbind_data: Option<Vec<u8>>,
	/// Verified TLS client-certificate identity (email SAN), enabling SASL
	/// EXTERNAL. Set by the network layer after a client-cert handshake.
	pub(super) client_identity: Option<String>,
	/// The client's peer IP, set by the network layer; used to enforce an app
	/// password's CIDR allowlist during authentication.
	pub(super) peer_ip: Option<std::net::IpAddr>,
	/// At-rest crypto for stored message bodies (read decode, append encode).
	pub(super) crypto: crate::storage::MessageCrypto,
	/// SEARCHRES (RFC 5182) saved set: the kind (`Seqnos`/`Uids`) plus the
	/// values themselves. Cleared on logout; replaced (not merged) by every
	/// successful `SEARCH ... RETURN (SAVE)`. Using `$` in a command whose
	/// UID-kind does not match the saved kind is rejected.
	pub(super) saved_search: Option<SavedSearch>,
	/// Days to keep expunged messages in `<account>/.archive/` before the
	/// hourly sweeper removes them. `0` keeps the legacy behaviour:
	/// expunge deletes the on-disk files immediately.
	pub(in crate::imap::session) retention_days: u64,
	/// What the operator decided about the special folders: the names an
	/// account's first folders get, and one spam folder or two.
	pub(super) folders: Arc<crate::imap::special_use::FolderPolicy>,
	/// Whether COMPRESS=DEFLATE is already active, so a second
	/// `COMPRESS` is refused rather than restarting the deflate context.
	pub(super) compressing: bool,
	/// The authentication protocol this session's listener serves
	/// (`Imap` or `Imaps`); tagged on every password attempt so a
	/// per-account `allowed_protocols` can admit or reject it. Defaults to
	/// `Imaps` to match the historical behaviour (`imaps` is the default
	/// listener and what tests assume).
	pub(super) auth_protocol: crate::config::Protocol,
	/// The bounded queue to the per-account Bayesian trainer. STORE feeds
	/// it on a `$Junk` / `$NotJunk` change. `None` disables training and
	/// STORE answers the same.
	pub(super) training: Option<crate::antispam::training_queue::TrainingQueue>,
	/// Whether SCRAM-SHA-256 / SCRAM-SHA-256-PLUS are enabled on this
	/// listener (the `[auth] scram` knob). `true` keeps the historical
	/// behaviour: both mechanisms advertised in `CAPABILITY AUTH=` and
	/// offered through `AUTHENTICATE`. `false` hides both on the wire
	/// and refuses an explicit `AUTHENTICATE` against them.
	pub(super) scram_enabled: bool,
	/// APPENDLIMIT (RFC 7889): the largest literal an APPEND or REPLACE
	/// command may carry. Follows `max_message_size`, the same
	/// cap the SMTP, REST and JMAP submission paths enforce. The default
	/// is [`super::super::command::DEFAULT_APPEND_LIMIT`]; raised or
	/// lowered by [`Session::with_append_limit`].
	pub(super) append_limit: usize,
	/// Octets of FETCH data one command builds before it answers
	/// `NO [LIMIT]`: [`super::super::bounds::MAX_FETCH_RESPONSE_OCTETS`].
	pub(super) fetch_response_limit: usize,
	/// Shared per-account counter. `Some` when the listener was built
	/// with a counter; the session claims one slot on every successful
	/// authentication and releases it on every disconnect path. `None`
	/// keeps the historical behaviour (no per-account cap).
	pub(super) per_account_counter: Option<Arc<crate::net::per_account_conn::PerAccountCounter>>,
	/// The slot the session holds on [`Session::per_account_counter`].
	/// `Some` between successful authentication and the next
	/// [`Session::release_per_account_slot`] call. Dropping the session
	/// without an explicit release (the test path) does not lose the
	/// slot: [`Session::release_per_account_slot`] is also called from
	/// [`Session::take_per_account_slot`] when the slot is taken and the
	/// function is not the only owner.
	pub(super) per_account_slot: Option<crate::net::per_account_conn::PerAccountSlot>,
}

/// A SEARCHRES-saved result set (RFC 5182).
#[derive(Debug, Clone)]
pub struct SavedSearch {
	/// `true` if the SAVING SEARCH was a UID SEARCH; `false` for a plain
	/// SEARCH. The flag exists so the consuming command can reject a
	/// kind-mismatched $ reference (see `Session::saved_search_ok`); the
	/// stored values are always UIDs regardless, so the saved entries
	/// continue to reference the same messages across expunges (§2.1).
	pub are_uids: bool,
	/// UIDs of the messages that matched the SAVING SEARCH, sorted by UID.
	/// Expunged messages disappear automatically; new messages do not.
	pub uids: Vec<u32>,
}

/// Default per-account storage quota in bytes (5 GiB).
pub const DEFAULT_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;

impl Session {
	/// The operator's folder policy for the accounts of this session.
	pub fn with_folders(mut self, folders: Arc<crate::imap::special_use::FolderPolicy>) -> Self {
		self.folders = folders;
		self
	}

	/// Days to keep expunged messages in `<account>/.archive/` before the
	/// hourly sweeper removes them. `0` keeps the legacy behaviour.
	pub fn with_retention_days(mut self, days: u64) -> Self {
		self.retention_days = days;
		self
	}

	/// Open a mailbox snapshot with this session's retention and at-rest
	/// crypto, sampling the clock once so every expunge in a single command
	/// shares the same archive timestamp.
	///
	/// Every session path that can end in an expunge must open through here.
	/// `Snapshot::open` leaves `retention_days` at zero, so a call site that
	/// slips back to it deletes the mail the operator asked to keep, and
	/// nothing else would say so.
	pub(super) fn open_snapshot(
		&self,
		account: &str,
		mailbox: &str,
	) -> std::io::Result<super::mailbox::Snapshot> {
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0);
		super::mailbox::Snapshot::open_at(
			&self.data_dir,
			account,
			mailbox,
			&self.crypto,
			self.retention_days,
			now,
		)
	}

	/// New session over an established TLS connection.
	pub fn new(hostname: &str, data_dir: PathBuf, directory: Arc<Directory>) -> Self {
		Session {
			hostname: hostname.to_string(),
			data_dir,
			directory,
			signed_in: None,
			state: State::NotAuthenticated { login_failures: 0 },
			pending_append: None,
			pending_command: None,
			pre_auth_literal_octets: 0,
			uidonly: false,
			imap4rev2: false,
			condstore: false,
			utf8_accept: false,
			idle_tag: None,
			notify_selected: None,
			tls_active: true,
			tls_available: false,
			quota_limit_bytes: DEFAULT_QUOTA_BYTES,
			pending_auth: None,
			scram_nonce: None,
			oauth: None,
			cbind_data: None,
			client_identity: None,
			peer_ip: None,
			crypto: crate::storage::MessageCrypto::disabled(),
			retention_days: 0,
			folders: Arc::default(),
			compressing: false,
			saved_search: None,
			auth_protocol: crate::config::Protocol::Imaps,
			training: None,
			scram_enabled: true,
			append_limit: super::super::command::DEFAULT_APPEND_LIMIT,
			fetch_response_limit: super::super::bounds::MAX_FETCH_RESPONSE_OCTETS,
			per_account_counter: None,
			per_account_slot: None,
		}
	}

	/// Set APPENDLIMIT (RFC 7889), the largest literal an APPEND or
	/// REPLACE command may carry. `0` keeps the built-in default
	/// ([`super::super::command::DEFAULT_APPEND_LIMIT`]); any other value
	/// is taken as given. The server's value flows from
	/// `max_message_size`, the same cap the SMTP, REST and
	/// JMAP submission paths enforce.
	pub fn with_append_limit(mut self, bytes: usize) -> Self {
		if bytes > 0 {
			self.append_limit = bytes;
		}
		self
	}

	/// APPENDLIMIT (RFC 7889), the largest literal an APPEND or REPLACE
	/// command may carry.
	pub fn append_limit(&self) -> usize {
		self.append_limit
	}

	/// Attach the shared per-account counter this listener enforces.
	/// `None` disables the cap. The counter is consulted on every
	/// successful authentication; the slot is released by the network
	/// layer when the connection ends.
	pub fn with_per_account_counter(
		mut self,
		counter: Arc<crate::net::per_account_conn::PerAccountCounter>,
	) -> Self {
		self.per_account_counter = Some(counter);
		self
	}

	/// Take and immediately drop the slot the session holds on the
	/// per-account counter, releasing one place for the same account.
	/// Called by the network layer on every disconnect path so the
	/// count goes back regardless of how the connection ends.
	pub fn release_per_account_slot(&mut self) {
		self.per_account_slot = None;
	}

	/// Hand the per-account slot to the caller. The caller owns the
	/// slot until it drops, which is how the IMAP server ensures the
	/// count is released on every disconnect path (success, error,
	/// panic, timeout) without having to thread the explicit release
	/// through every error path.
	pub fn take_per_account_slot(
		&mut self,
	) -> Option<crate::net::per_account_conn::PerAccountSlot> {
		self.per_account_slot.take()
	}

	/// Tag every password authentication attempt through this session with
	/// `protocol` so the directory's per-account `allowed_protocols` set
	/// can admit or reject it. Use the [`Protocol`](crate::config::Protocol) value matching the
	/// listener kind (`Protocol::Imaps` for implicit-TLS port 993,
	/// `Protocol::Imap` for the STARTTLS port 143).
	pub fn with_auth_protocol(mut self, protocol: crate::config::Protocol) -> Self {
		self.auth_protocol = protocol;
		self
	}

	/// Attach the training queue, so a `$Junk` / `$NotJunk` change made
	/// through STORE teaches the scope of the account.
	pub fn with_training(mut self, queue: crate::antispam::training_queue::TrainingQueue) -> Self {
		self.training = Some(queue);
		self
	}

	/// Use `crypto` to decode/encode stored message bodies at rest.
	pub fn with_crypto(mut self, crypto: crate::storage::MessageCrypto) -> Self {
		self.crypto = crypto;
		self
	}

	/// Set the verified TLS client-certificate identity (email), enabling SASL
	/// EXTERNAL for this connection.
	pub fn set_client_identity(&mut self, identity: Option<String>) {
		self.client_identity = identity;
	}

	/// Set the client's peer IP, used to enforce app-password CIDR allowlists.
	pub fn set_peer_ip(&mut self, ip: Option<std::net::IpAddr>) {
		self.peer_ip = ip;
	}

	/// Set the default storage quota (bytes) used when an account has no
	/// per-account or per-domain quota of its own.
	pub fn with_quota_limit(mut self, bytes: u64) -> Self {
		self.quota_limit_bytes = bytes;
		self
	}

	/// The storage quota in force for the authenticated account: its own /
	/// domain quota from the directory, else the server default. `None` is
	/// no limit (a quota of 0), the same rule every delivery path applies.
	pub(super) fn effective_quota(&self) -> Option<u64> {
		let account = self.account()?;
		crate::smtp::quota::limit_for(&self.directory, account, self.quota_limit_bytes)
	}

	/// Provide the `tls-server-end-point` channel-binding data (server
	/// certificate hash), enabling AUTH=SCRAM-SHA-256-PLUS.
	pub fn with_channel_binding(mut self, cert_hash: Vec<u8>) -> Self {
		self.cbind_data = Some(cert_hash);
		self
	}

	/// Mark this session as starting in plaintext with STARTTLS available.
	pub fn with_starttls(mut self) -> Self {
		self.tls_active = false;
		self.tls_available = true;
		self
	}

	/// Notify the session that the STARTTLS handshake completed: TLS is now
	/// active, STARTTLS is no longer available, and any pre-TLS login
	/// failures have been forgotten (a successful STARTTLS is a clean slate).
	pub fn tls_started(&mut self) {
		self.tls_active = true;
		self.tls_available = false;
		self.state = State::NotAuthenticated { login_failures: 0 };
	}
}
