//! A denial the resolver proved is an answer that the name has nothing, and
//! a name that cannot be written on the wire has nothing either. Only a
//! denial that failed validation, or could not be judged, is a failure.

use hickory_resolver::proto::dnssec::Proof;

use super::server::{self, Reply};
use super::{DnsFailure, DnsLookup, denial_is_empty};
use crate::dane::rrset::TlsaRrset;

#[test]
fn a_denial_proven_secure_is_an_empty_answer() {
	assert!(denial_is_empty(Proof::Secure));
}

#[test]
fn a_denial_from_an_unsigned_zone_is_an_empty_answer() {
	assert!(denial_is_empty(Proof::Insecure));
}

#[test]
fn a_denial_that_fails_validation_is_a_temporary_failure() {
	assert!(!denial_is_empty(Proof::Bogus));
}

#[test]
fn a_denial_that_cannot_be_judged_is_a_temporary_failure() {
	assert!(!denial_is_empty(Proof::Indeterminate));
}

#[tokio::test]
async fn a_name_that_cannot_be_written_has_no_addresses() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	assert_eq!(dns.addresses("%{i}.x.example").await, Ok(Vec::new()));
}

#[tokio::test]
async fn a_name_that_cannot_be_written_has_no_tlsa_record() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	assert_eq!(
		dns.tlsa("_25._tcp.%{i}.x.example").await,
		Ok(TlsaRrset::Absent)
	);
}

#[tokio::test]
async fn an_address_lookup_that_fails_is_still_a_temporary_failure() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	assert_eq!(
		dns.addresses("mail.example.com").await,
		Err(DnsFailure::Temporary)
	);
}
