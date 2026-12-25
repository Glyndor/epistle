//! The lines a ban writes name an account only by its pseudonym, and an
//! address as it is.

use std::net::IpAddr;
use std::sync::Arc;

use super::auth_audit::{CapturedEvent, auth_blob, directory_with_alice, run_with_capture};
use crate::antispam::bans::tests::base::FakeBanStore;
use crate::antispam::bans::{self, BanInfo, BanPolicy};
use crate::smtp::auth::tests::base::fixture_password;

fn peer() -> IpAddr {
	"203.0.113.7".parse().expect("peer")
}

/// The ban events of one attempt on `alice` with `subject` banned, on a
/// network the account has used before when `known` is set.
fn ban_events(subject: &str, known: bool) -> Vec<CapturedEvent> {
	let store = Arc::new(FakeBanStore::new(BanPolicy::default()));
	store.arm_ban(
		subject,
		BanInfo {
			reason: "too many failures".to_string(),
			until_secs: u64::MAX,
		},
	);
	if known {
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.expect("clock")
			.as_secs();
		store.arm_known_network("alice", "203.0.113.7", now);
	}
	let directory = directory_with_alice(fixture_password()).with_ban_store(store);
	let runtime = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(1)
		.enable_all()
		.build()
		.expect("runtime");
	let _entered = runtime.enter();
	run_with_capture(|| {
		let _ = directory.check_ban("alice", Some(peer()), crate::config::Protocol::Api);
	})
}

fn assert_identifier(events: &[CapturedEvent], event: &str, expected: &str) {
	let found = events
		.iter()
		.find(|e| e.fields.get("event").map(String::as_str) == Some(event))
		.unwrap_or_else(|| panic!("no {event} event"));
	assert_eq!(
		found.fields.get("identifier").map(String::as_str),
		Some(expected),
		"identifier of {event}"
	);
}

#[test]
fn an_account_or_pair_ban_logs_the_pseudonym() {
	for subject in [
		bans::subject_account("alice"),
		bans::subject_pair("alice", Some(peer())),
	] {
		let events = ban_events(&subject, false);
		assert_identifier(&events, "auth.banned", &crate::log_id::account("alice"));
		assert!(
			!auth_blob(&events).contains("alice"),
			"an account name was logged"
		);
	}
}

#[test]
fn a_bypassed_ban_logs_the_pseudonym() {
	let events = ban_events(&bans::subject_account("alice"), true);
	assert_identifier(
		&events,
		"auth.banned_bypass",
		&crate::log_id::account("alice"),
	);
	assert!(
		!auth_blob(&events).contains("alice"),
		"an account name was logged"
	);
}

#[test]
fn an_address_ban_logs_the_address() {
	let events = ban_events(&bans::subject_ip(peer()), false);
	assert_identifier(&events, "auth.banned", "203.0.113.7");
}
