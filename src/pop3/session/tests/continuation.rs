use super::{Backend, Response, Session};
use crate::directory_store::AccountId;
use crate::net::per_account_conn::PerAccountCounter;
use crate::pop3::command::Command;
use crate::smtp::auth::tests::base::fixture_password;
use crate::smtp::directory::hash_gate::Verdict;
use base64::Engine;
use std::sync::{Arc, Mutex};

struct Login;
impl Backend for Login {
	fn verify(&self, user: &str, pass: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		(user == "alice" && pass == fixture_password()).then(|| "alice".into())
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		Vec::new()
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn pop3_plain_continuation_login_and_cancel_wire() {
	let mut session = Session::new(Login);
	assert!(
		session.handle_line("AUTH PLAIN").encode() == b"+ \r\n",
		"POP3 AUTH PLAIN must send an empty continuation"
	);
	let encoded = base64::engine::general_purpose::STANDARD
		.encode(format!("\0alice\0{}", fixture_password()));
	assert!(
		session.handle_line(&encoded).encode() == b"+OK mailbox ready, 0 messages\r\n",
		"POP3 continuation must authenticate the client response"
	);
	assert!(
		session.handle_line("STAT").encode() == b"+OK 0 0\r\n",
		"POP3 continuation login must enter transaction state"
	);
	let mut session = Session::new(Login);
	assert!(
		session.handle_line("AUTH PLAIN").encode() == b"+ \r\n",
		"POP3 AUTH PLAIN must send an empty continuation"
	);
	assert!(
		session.handle_line("*").encode() == b"-ERR authentication cancelled\r\n",
		"POP3 asterisk must cancel authentication"
	);
	assert!(
		session.handle_line("STAT").encode() == b"-ERR authenticate first\r\n",
		"POP3 cancellation must leave authorization state"
	);
	session.handle_line("AUTH PLAIN");
	assert!(
		session.handle_line(&encoded).encode() == b"+OK mailbox ready, 0 messages\r\n",
		"POP3 must allow another login after cancellation"
	);
}

/// When the account is replaced relative to the mailbox listing.
enum Replaced {
	/// Already replaced when the sign-in starts.
	Before,
	/// Replaced while the listing runs.
	During,
	/// Never replaced.
	Never,
}

/// What a mailbox shares with the test that drives it.
#[derive(Default)]
struct Shared {
	/// Whether the account still holds the identifier it signed in with.
	current: Mutex<bool>,
	/// Whether the mailbox was listed.
	listed: Mutex<bool>,
	/// The unique-ids a session asked to remove.
	removed: Mutex<Vec<String>>,
}

impl Shared {
	/// The account is replaced: it no longer holds the identifier it signed
	/// in with.
	fn replace(&self) {
		*self.current.lock().expect("mailbox state") = false;
	}

	/// Whether the mailbox was listed.
	fn listed(&self) -> bool {
		*self.listed.lock().expect("mailbox state")
	}

	/// The unique-ids a session asked to remove.
	fn removed(&self) -> Vec<String> {
		self.removed.lock().expect("mailbox state").clone()
	}
}

/// A mailbox whose account can be replaced while the session signs in.
struct Mailbox {
	/// The state the test shares with the mailbox.
	shared: Arc<Shared>,
	/// The identifier the account held when it signed in.
	id: AccountId,
	/// When the listing replaces the account.
	replaced: Replaced,
	/// The messages the inbox holds.
	messages: Vec<(String, usize)>,
}

impl Mailbox {
	/// A mailbox whose account is replaced as `replaced` says, and the
	/// state the test shares with it.
	fn new(replaced: Replaced) -> (Self, Arc<Shared>) {
		let shared = Arc::new(Shared {
			current: Mutex::new(!matches!(replaced, Replaced::Before)),
			..Shared::default()
		});
		(
			Self {
				shared: Arc::clone(&shared),
				id: AccountId::new(),
				replaced,
				messages: vec![("first".into(), 10), ("second".into(), 20)],
			},
			shared,
		)
	}
}

impl Backend for Mailbox {
	fn verify(&self, user: &str, pass: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		(user == "alice" && pass == fixture_password()).then(|| "alice".into())
	}
	fn verify_identity(
		&self,
		user: &str,
		pass: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> (Verdict, Option<crate::smtp::directory::SignedIn>) {
		match self.verify(user, pass, peer_ip) {
			Some(account) => (
				Verdict::Admitted {
					account,
					label: None,
				},
				Some(signed_as(self.id)),
			),
			None => (Verdict::Refused, None),
		}
	}
	fn session_is_current(
		&self,
		_account: &str,
		_signed_in_as: Option<crate::smtp::directory::SignedIn>,
	) -> bool {
		*self.shared.current.lock().expect("mailbox state")
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		*self.shared.listed.lock().expect("mailbox state") = true;
		if matches!(self.replaced, Replaced::During) {
			self.shared.replace();
		}
		self.messages.clone()
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, uids: &[String]) -> std::io::Result<()> {
		self.shared
			.removed
			.lock()
			.expect("mailbox state")
			.extend_from_slice(uids);
		Ok(())
	}
}

/// A session for `mailbox` that counts its connections per account.
fn session_in(
	peer: std::net::IpAddr,
	counter: Arc<PerAccountCounter>,
	mailbox: Mailbox,
) -> Session<Mailbox> {
	let mut session = Session::new(mailbox);
	session.set_peer_ip(Some(peer));
	session.with_per_account_counter(counter)
}

/// The reply to a sign-in that opens a mailbox.
fn sign_in(session: &mut Session<Mailbox>) -> Response {
	session.handle(Command::User("alice".into()));
	session.handle(Command::Pass(fixture_password().to_string()))
}

#[test]
fn a_login_whose_account_was_replaced_before_the_listing_ends_without_the_mailbox() {
	let (mailbox, shared) = Mailbox::new(Replaced::Before);
	let peer: std::net::IpAddr = "203.0.113.7".parse().expect("peer");
	let counter = Arc::new(PerAccountCounter::new(1, 1));
	let mut session = session_in(peer, Arc::clone(&counter), mailbox);
	let response = sign_in(&mut session);
	assert_eq!(
		response,
		Response::Closing("account no longer available".to_string()),
		"a login whose account was replaced must close without naming the mailbox"
	);
	assert!(!session.is_authenticated(), "the session opened a mailbox");
	assert!(
		!shared.listed(),
		"the mailbox of a replaced account was listed"
	);
	assert_eq!(counter.total("alice"), 0, "the per-account slot was kept");
	// The slot went back, so a second session of the same account fits
	// under a limit of one.
	let (mailbox, _) = Mailbox::new(Replaced::Never);
	let mut second = session_in(peer, Arc::clone(&counter), mailbox);
	assert!(
		matches!(sign_in(&mut second), Response::Ok(_)),
		"the per-account slot was not given back"
	);
}

#[test]
fn a_login_whose_account_was_replaced_during_the_listing_ends_without_the_mailbox() {
	let (mailbox, shared) = Mailbox::new(Replaced::During);
	let peer: std::net::IpAddr = "203.0.113.8".parse().expect("peer");
	let counter = Arc::new(PerAccountCounter::new(1, 1));
	let mut session = session_in(peer, Arc::clone(&counter), mailbox);
	let response = sign_in(&mut session);
	assert_eq!(
		response,
		Response::Closing("account no longer available".to_string()),
		"a login whose account was replaced while the mailbox was listed must close"
	);
	assert!(!session.is_authenticated(), "the session opened a mailbox");
	assert!(shared.listed(), "the mailbox was never listed");
	assert_eq!(counter.total("alice"), 0, "the per-account slot was kept");
	let (mailbox, _) = Mailbox::new(Replaced::Never);
	let mut second = session_in(peer, Arc::clone(&counter), mailbox);
	assert!(
		matches!(sign_in(&mut second), Response::Ok(_)),
		"the per-account slot was not given back"
	);
}

#[test]
fn a_login_whose_account_is_current_opens_the_mailbox() {
	let (mailbox, shared) = Mailbox::new(Replaced::Never);
	let mut session = Session::new(mailbox);
	let response = sign_in(&mut session);
	assert_eq!(
		response,
		Response::Ok("mailbox ready, 2 messages".to_string())
	);
	assert!(session.is_authenticated(), "the session opened no mailbox");
	assert!(shared.listed(), "the mailbox was never listed");
}

#[test]
fn a_replacement_between_dele_and_quit_closes_without_deleting() {
	let (mailbox, shared) = Mailbox::new(Replaced::Never);
	let mut session = Session::new(mailbox);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	assert!(matches!(session.handle(Command::Dele(1)), Response::Ok(_)));
	shared.replace();
	assert_eq!(
		session.handle(Command::Quit),
		Response::Closing("account no longer available".to_string()),
		"a replaced account must close the session"
	);
	assert!(
		shared.removed().is_empty(),
		"the closed session deleted a message"
	);
}

/// What a sign-in as `id` holds, read from a directory that names it.
fn signed_as(id: AccountId) -> crate::smtp::directory::SignedIn {
	crate::smtp::directory::Directory::default()
		.with_account_ids([("alice".to_string(), id)])
		.signed_in("alice", crate::config::Protocol::Pop3s)
}
