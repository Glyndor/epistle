//! The rules of what is counted, kept pure: fading, the network that caps a
//! spam observation, the shared domains, and the verified identity.

use super::*;
use crate::dkim::{DkimOutcome, DkimResult};
use std::net::IpAddr;

fn signature(outcome: DkimOutcome, domain: Option<&str>) -> DkimResult {
	DkimResult {
		outcome,
		domain: domain.map(str::to_owned),
	}
}

#[test]
fn a_tally_is_unchanged_when_no_time_has_passed() {
	assert_eq!(decay_factor(0.0, 30), 1.0);
	assert_eq!(decayed(7, 1.0), 7);
}

#[test]
fn a_tally_halves_after_one_half_life() {
	let day = 86_400.0;
	assert!((decay_factor(30.0 * day, 30) - 0.5).abs() < 1e-12);
	assert!((decay_factor(60.0 * day, 30) - 0.25).abs() < 1e-12);
	assert_eq!(decayed(4, decay_factor(30.0 * day, 30)), 2);
}

#[test]
fn a_moment_of_fading_does_not_lose_an_observation() {
	assert_eq!(decayed(1, decay_factor(0.001, 30)), 1);
	assert_eq!(decayed(3, decay_factor(0.001, 30)), 3);
}

#[test]
fn a_negative_age_or_a_zero_half_life_never_yields_nan() {
	assert_eq!(decay_factor(-5.0, 30), 1.0);
	let factor = decay_factor(86_400.0, 0);
	assert!(factor.is_finite());
	assert!(factor > 0.0 && factor < 1.0);
}

#[test]
fn an_ipv4_client_is_capped_by_its_slash_24() {
	let ip: IpAddr = "203.0.113.77".parse().expect("address");
	assert_eq!(source_network(ip), "203.0.113.0/24");
	let mapped: IpAddr = "::ffff:203.0.113.77".parse().expect("address");
	assert_eq!(source_network(mapped), "203.0.113.0/24");
}

#[test]
fn an_ipv6_client_is_capped_by_its_slash_64() {
	let ip: IpAddr = "2001:db8:abcd:12:ffff::9".parse().expect("address");
	assert_eq!(source_network(ip), "2001:db8:abcd:12::/64");
}

#[test]
fn a_shared_domain_matches_itself_only_whole() {
	let shared = vec!["big.example".to_owned()];
	assert!(is_shared(&shared, "big.example"));
	assert!(!is_shared(&shared, "sub.big.example"));
	assert!(!is_shared(&shared, "xbig.example"));
}

#[test]
fn a_wildcard_entry_matches_subdomains_but_not_the_apex_or_a_sibling() {
	let shared = vec!["*.big.example".to_owned()];
	assert!(is_shared(&shared, "a.big.example"));
	assert!(is_shared(&shared, "a.b.big.example"));
	assert!(!is_shared(&shared, "big.example"));
	assert!(!is_shared(&shared, "evilbig.example"));
	assert!(!is_shared(&[], "big.example"));
}

#[test]
fn spf_for_the_envelope_domain_verifies_it() {
	assert_eq!(
		verified_domain(true, Some("mail.example.org"), &[]),
		Some("mail.example.org".to_owned())
	);
}

#[test]
fn an_aligned_dkim_pass_verifies_its_domain_when_spf_did_not() {
	let dkim = [signature(DkimOutcome::Pass, Some("example.org"))];
	assert_eq!(
		verified_domain(false, Some("bounce.example.org"), &dkim),
		Some("example.org".to_owned())
	);
}

#[test]
fn a_dkim_signature_that_failed_or_is_not_aligned_verifies_nothing() {
	let failed = [signature(DkimOutcome::Fail, Some("example.org"))];
	assert_eq!(verified_domain(false, Some("example.org"), &failed), None);
	let other = [signature(DkimOutcome::Pass, Some("other.net"))];
	assert_eq!(verified_domain(false, Some("example.org"), &other), None);
}

#[test]
fn a_message_without_an_envelope_domain_verifies_nothing() {
	let dkim = [signature(DkimOutcome::Pass, Some("example.org"))];
	assert_eq!(verified_domain(true, None, &dkim), None);
	assert_eq!(verified_domain(false, None, &[]), None);
}

const HOST: &str = "mail.example.org";

#[test]
fn the_identity_on_arrival_is_read_from_the_servers_own_results() {
	let raw = format!(
		"Received: from x\r\nAuthentication-Results: {HOST};\r\n\tspf=pass smtp.mailfrom=Example.ORG;\r\n\tdkim=none\r\n\r\nbody\r\n"
	);
	assert_eq!(
		verified_on_arrival(raw.as_bytes(), HOST),
		Some("example.org".to_owned())
	);
}

#[test]
fn an_aligned_dkim_pass_on_arrival_verifies_its_domain() {
	let raw = format!(
		"Authentication-Results: {HOST};\r\n\tspf=fail smtp.mailfrom=bounce.example.org;\r\n\tdkim=pass header.d=example.org\r\n\r\n"
	);
	assert_eq!(
		verified_on_arrival(raw.as_bytes(), HOST),
		Some("example.org".to_owned())
	);
}

#[test]
fn results_under_another_host_name_verify_nothing() {
	let raw =
		"Authentication-Results: other.example;\r\n\tspf=pass smtp.mailfrom=example.org\r\n\r\n"
			.to_string();
	assert_eq!(verified_on_arrival(raw.as_bytes(), HOST), None);
}

#[test]
fn a_message_without_results_verifies_nothing() {
	assert_eq!(
		verified_on_arrival(b"Subject: x\r\n\r\nbody\r\n", HOST),
		None
	);
}

#[test]
fn results_past_the_header_block_are_not_read() {
	let raw = format!(
		"Subject: x\r\n\r\nAuthentication-Results: {HOST};\r\n\tspf=pass smtp.mailfrom=example.org\r\n"
	);
	assert_eq!(verified_on_arrival(raw.as_bytes(), HOST), None);
}
