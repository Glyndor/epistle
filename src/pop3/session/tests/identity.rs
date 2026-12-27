use super::{Backend, Command, Response, Session};
use crate::directory_store::AccountId;
use crate::net::per_account_conn::PerAccountCounter;
use crate::smtp::auth::tests::base::fixture_password;
use crate::smtp::directory::hash_gate::Verdict;
use base64::Engine;
use std::sync::{Arc, Mutex};

pub(super) struct IdentityBackend {
	admission: Verdict,
	signed_in_as: Option<crate::smtp::directory::SignedIn>,
	current: Mutex<Option<crate::smtp::directory::SignedIn>>,
	pub(super) missing_is_current: bool,
	listed: Mutex<bool>,
	replace_during_list: bool,
}

impl IdentityBackend {
	pub(super) fn admitted() -> (Self, AccountId) {
		let id = AccountId::new();
		(
			Self {
				admission: Verdict::Admitted {
					account: "alice".into(),
					label: None,
				},
				signed_in_as: Some(signed_as(id)),
				current: Mutex::new(Some(signed_as(id))),
				missing_is_current: true,
				listed: Mutex::new(false),
				replace_during_list: false,
			},
			id,
		)
	}

	pub(super) fn replace(&self, id: Option<AccountId>) {
		*self.current.lock().expect("identity state") = id.map(signed_as);
	}
}

impl Backend for IdentityBackend {
	fn verify(&self, user: &str, pass: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		(user == "alice" && pass == fixture_password()).then(|| "alice".into())
	}

	fn verify_identity(
		&self,
		_user: &str,
		_pass: &str,
		_: Option<std::net::IpAddr>,
	) -> (Verdict, Option<crate::smtp::directory::SignedIn>) {
		(
			match &self.admission {
				Verdict::Admitted { account, label } => Verdict::Admitted {
					account: account.clone(),
					label: label.clone(),
				},
				Verdict::Refused => Verdict::Refused,
				Verdict::Busy => Verdict::Busy,
			},
			self.signed_in_as,
		)
	}

	fn session_is_current(
		&self,
		account: &str,
		signed_in_as: Option<crate::smtp::directory::SignedIn>,
	) -> bool {
		account == "alice"
			&& match signed_in_as {
				Some(signed) => *self.current.lock().expect("identity state") == Some(signed),
				None => self.missing_is_current,
			}
	}

	fn list(&self, _: &str) -> Vec<(String, usize)> {
		*self.listed.lock().expect("identity state") = true;
		if self.replace_during_list {
			self.replace(None);
		}
		vec![("first".into(), 10)]
	}

	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}

	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

pub(super) fn sign_in(session: &mut Session<IdentityBackend>) -> Response {
	session.handle(Command::User("alice".into()));
	session.handle(Command::Pass(fixture_password().to_string()))
}

#[test]
fn user_pass_session_checks_the_identifier_it_signed_in_with() {
	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	assert_eq!(session.handle(Command::Stat), Response::Ok("1 10".into()));
}

#[test]
fn replacement_by_an_account_with_the_same_name_closes_stat_and_list() {
	let (backend, _) = IdentityBackend::admitted();
	let replacement = AccountId::new();
	let mut session = Session::new(backend);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	session.backend.replace(Some(replacement));
	assert_eq!(
		session.handle(Command::Stat),
		Response::Closing("account no longer available".into())
	);

	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	session.backend.replace(Some(AccountId::new()));
	assert_eq!(
		session.handle(Command::List(None)),
		Response::Closing("account no longer available".into())
	);
}

#[test]
fn replacement_after_login_closes_stat() {
	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	session.backend.replace(None);
	assert_eq!(
		session.handle(Command::Stat),
		Response::Closing("account no longer available".into())
	);
}

#[test]
fn plain_initial_response_opens_a_ready_mailbox() {
	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	let encoded = base64::engine::general_purpose::STANDARD
		.encode(format!("\0alice\0{}", fixture_password()));
	assert_eq!(
		session.handle_line(&format!("AUTH PLAIN {encoded}")),
		Response::Ok("mailbox ready, 1 messages".into())
	);
	assert_eq!(session.handle(Command::Stat), Response::Ok("1 10".into()));
}

#[test]
fn a_missing_identifier_can_remain_current_or_close() {
	for current in [true, false] {
		let backend = IdentityBackend {
			admission: Verdict::Admitted {
				account: "alice".into(),
				label: None,
			},
			signed_in_as: None,
			current: Mutex::new(None),
			missing_is_current: current,
			listed: Mutex::new(false),
			replace_during_list: false,
		};
		let mut session = Session::new(backend);
		if current {
			assert!(matches!(sign_in(&mut session), Response::Ok(_)));
			assert_eq!(session.handle(Command::Stat), Response::Ok("1 10".into()));
		} else {
			assert_eq!(
				sign_in(&mut session),
				Response::Closing("account no longer available".into())
			);
			assert!(!*session.backend.listed.lock().expect("listing state"));
		}
	}
}

#[test]
fn plain_login_replaced_before_listing_closes_and_releases_account_slot() {
	let (mut backend, _) = IdentityBackend::admitted();
	backend.replace(None);
	backend.missing_is_current = false;
	let peer: std::net::IpAddr = "203.0.113.9".parse().expect("peer");
	let counter = Arc::new(PerAccountCounter::new(1, 1));
	let mut session = Session::new(backend);
	session.set_peer_ip(Some(peer));
	session = session.with_per_account_counter(Arc::clone(&counter));
	let encoded = base64::engine::general_purpose::STANDARD
		.encode(format!("\0alice\0{}", fixture_password()));
	assert_eq!(
		session.handle_line(&format!("AUTH PLAIN {encoded}")),
		Response::Closing("account no longer available".into())
	);
	assert!(!*session.backend.listed.lock().expect("listing state"));
	assert_eq!(counter.total("alice"), 0);
}

#[test]
fn user_pass_replaced_during_listing_closes_and_releases_account_slot() {
	let (mut backend, _) = IdentityBackend::admitted();
	backend.replace_during_list = true;
	let peer: std::net::IpAddr = "203.0.113.9".parse().expect("peer");
	let counter = Arc::new(PerAccountCounter::new(1, 1));
	let mut session = Session::new(backend);
	session.set_peer_ip(Some(peer));
	session = session.with_per_account_counter(Arc::clone(&counter));

	assert_eq!(
		sign_in(&mut session),
		Response::Closing("account no longer available".into())
	);
	assert_eq!(counter.total("alice"), 0);
}

#[test]
fn plain_auth_without_a_nul_separator_fails_before_listing() {
	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	let encoded = base64::engine::general_purpose::STANDARD.encode("alice");

	assert_eq!(
		session.handle_line(&format!("AUTH PLAIN {encoded}")),
		Response::Err("[AUTH] authentication failed".into())
	);
	assert!(!session.is_authenticated());
	assert!(!*session.backend.listed.lock().expect("listing state"));
}

#[test]
fn busy_verification_retries_without_opening_a_mailbox() {
	let (mut backend, _) = IdentityBackend::admitted();
	backend.admission = Verdict::Busy;
	let mut session = Session::new(backend);
	assert_eq!(
		sign_in(&mut session),
		Response::Err("[SYS/TEMP] try again later".into())
	);
	assert!(!session.is_authenticated());
	assert!(!*session.backend.listed.lock().expect("listing state"));
}

#[test]
fn refused_verification_is_generic_and_leaves_authorization_state() {
	let (mut backend, _) = IdentityBackend::admitted();
	backend.admission = Verdict::Refused;
	let mut session = Session::new(backend);
	assert_eq!(
		sign_in(&mut session),
		Response::Err("[AUTH] authentication failed".into())
	);
	assert!(!session.is_authenticated());
	assert!(!*session.backend.listed.lock().expect("listing state"));
}

/// What a sign-in as `id` holds, read from a directory that names it.
fn signed_as(id: AccountId) -> crate::smtp::directory::SignedIn {
	crate::smtp::directory::Directory::default()
		.with_account_ids([("alice".to_string(), id)])
		.signed_in("alice", crate::config::Protocol::Pop3s)
}
