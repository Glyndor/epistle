//! `srs_forward_refusal`: what an operator is told for a domain that has
//! no secret to sign a forwarded sender with, and the silence for one that
//! has.

use crate::test_support::fixtures::fresh_secret;

use super::base::{entry, load};

#[test]
fn the_server_wide_secret_signs_every_domain() {
	let config = load(&format!(
		"domains = [\"a.example\"]\nsrs_secret = \"{}\"\n",
		fresh_secret()
	))
	.expect("a domain with the server-wide secret loads");
	assert!(
		config.srs_forward_refusal("a.example").is_none(),
		"the server-wide secret signs the domain"
	);
}

#[test]
fn a_secret_of_its_own_signs_the_domain() {
	let config = load(&format!(
		"domains = [\"a.example\"]\n{}",
		entry("a.example", &fresh_secret())
	))
	.expect("a domain with a secret of its own loads");
	assert!(
		config.srs_forward_refusal("a.example").is_none(),
		"the secret of its own signs the domain"
	);
}

#[test]
fn a_domain_with_no_secret_at_all_is_named() {
	let config = load("domains = [\"a.example\"]\n").expect("a domain with no secret loads");
	let reason = config
		.srs_forward_refusal("a.example")
		.expect("a.example has no secret to sign with");
	assert!(reason.contains("a.example"), "{reason}");
	assert!(reason.contains("[[srs_domain]]"), "{reason}");
}
