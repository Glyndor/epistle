//! The one comparison a signed-in session makes before it goes on.

use super::*;
use crate::config::Protocol;
use crate::directory_store::AccountId;

/// What `account` holds in `directory` for a sign-in through IMAPS.
fn signed(directory: &Directory, account: &str) -> SignedIn {
	directory.signed_in(account, Protocol::Imaps)
}

#[test]
fn account_ids_are_resolved_case_insensitively_for_live_accounts() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("Alice".to_string(), id)]);
	assert_eq!(directory.account_id("ALICE"), Some(id));
	assert!(directory.session_is_current("alice", signed(&directory, "alice")));
}

#[test]
fn a_session_is_current_only_for_the_account_that_signed_in() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("alice".to_string(), id)]);
	let signed_in = signed(&directory, "alice");
	assert!(directory.session_is_current("Alice", signed_in));
	// Another account under the name holds another identifier.
	let replaced = Directory::default().with_account_ids([("alice".to_string(), AccountId::new())]);
	assert!(!replaced.session_is_current("alice", signed_in));
	// A removed account holds none.
	assert!(!Directory::default().session_is_current("alice", signed_in));
	let disabled = directory.with_disabled(["alice".to_string()]);
	assert!(!disabled.session_is_current("alice", signed_in));
}

#[test]
fn an_account_of_an_external_directory_holds_no_identifier_and_goes_on() {
	let directory = Directory::default().with_credential_marks([("carol".to_string(), 1)]);
	assert!(directory.session_is_current("carol", signed(&directory, "carol")));
}

#[test]
fn an_account_waiting_for_a_credential_reset_is_not_current() {
	let id = AccountId::new();
	let directory = Directory::default().with_account_ids([("alice".to_string(), id)]);
	assert!(directory.session_is_current("alice", signed(&directory, "alice")));
	let reset = directory.with_credential_reset(["alice".to_string()]);
	assert!(!reset.session_is_current("alice", signed(&reset, "alice")));
	assert!(!reset.session_is_current("Alice", signed(&reset, "alice")));
}

fn directory_with_mark(id: AccountId, mark: Option<u64>) -> Directory {
	let directory = Directory::default().with_account_ids([("alice".to_string(), id)]);
	match mark {
		Some(mark) => directory.with_credential_marks([("alice".to_string(), mark)]),
		None => directory,
	}
}

#[test]
fn a_password_or_second_factor_change_ends_a_session_opened_with_the_former_one() {
	let id = AccountId::new();
	let before = directory_with_mark(id, Some(0));
	let signed = before.signed_in("alice", crate::config::Protocol::Imaps);
	assert!(before.session_is_current("alice", signed));
	// A change moves the generation the account holds.
	let after = directory_with_mark(id, Some(1));
	assert!(!after.session_is_current("alice", signed));
	assert!(after.signed_in("alice", crate::config::Protocol::Imaps) != signed);
}

#[test]
fn a_session_stays_current_while_the_credential_mark_holds() {
	let id = AccountId::new();
	let before = directory_with_mark(id, Some(7));
	let signed = before.signed_in("alice", crate::config::Protocol::Pop3s);
	let same = directory_with_mark(id, Some(7));
	assert!(same.session_is_current("alice", signed));
}

#[test]
fn narrowing_the_allowlist_ends_the_sessions_of_the_protocol_removed() {
	let id = AccountId::new();
	let open = directory_with_mark(id, Some(0));
	let signed = open.signed_in("alice", crate::config::Protocol::Imaps);
	assert!(open.session_is_current("alice", signed));
	let narrowed = directory_with_mark(id, Some(0)).with_allowed_protocols([(
		"alice".to_string(),
		vec![crate::config::Protocol::Submission],
	)]);
	assert!(!narrowed.session_is_current("alice", signed));
}

#[test]
fn an_account_removed_from_an_external_directory_ends_its_session() {
	let directory = Directory::default().with_credential_marks([("carol".to_string(), 42)]);
	let signed = directory.signed_in("carol", crate::config::Protocol::ManageSieve);
	assert!(directory.session_is_current("carol", signed));
	assert!(!Directory::default().session_is_current("carol", signed));
}

fn app_password(label: &str, secret: &str) -> crate::directory_store::AppPassword {
	crate::directory_store::AppPassword {
		number: 0,
		rotated_from: 0,
		label: label.to_string(),
		hash: crate::smtp::auth::tests::base::hash(secret),
		expires_at: None,
		ip_cidr: None,
		save_sent: None,
		account_id: None,
		protocols: None,
		created_at: None,
	}
}

#[test]
fn revoking_an_app_password_ends_only_the_sessions_that_used_it() {
	let id = AccountId::new();
	let laptop = app_password("laptop", "laptop-secret");
	let phone = app_password("phone", "phone-secret");
	let directory = directory_with_mark(id, Some(0)).with_app_passwords([
		("alice".to_string(), laptop.clone()),
		("alice".to_string(), phone.clone()),
	]);
	let by_laptop =
		directory.signed_in_with("alice", crate::config::Protocol::Imap, Some("laptop"));
	let by_phone = directory.signed_in_with("alice", crate::config::Protocol::Imap, Some("phone"));
	let primary = directory.signed_in("alice", crate::config::Protocol::Imap);
	// Revoke the laptop password: the phone one and the primary password stay.
	let revoked =
		directory_with_mark(id, Some(0)).with_app_passwords([("alice".to_string(), phone)]);
	assert!(!revoked.session_is_current("alice", by_laptop));
	assert!(revoked.session_is_current("alice", by_phone));
	assert!(revoked.session_is_current("alice", primary));
}

#[test]
fn rotating_an_app_password_ends_the_sessions_that_used_the_former_secret() {
	let id = AccountId::new();
	let before = directory_with_mark(id, Some(0))
		.with_app_passwords([("alice".to_string(), app_password("laptop", "old-secret"))]);
	let signed = before.signed_in_with("alice", crate::config::Protocol::Imap, Some("laptop"));
	assert!(before.session_is_current("alice", signed));
	let after = directory_with_mark(id, Some(0))
		.with_app_passwords([("alice".to_string(), app_password("laptop", "new-secret"))]);
	assert!(!after.session_is_current("alice", signed));
}
