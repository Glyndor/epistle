//! `mx` mechanism name limit (RFC 7208 §4.6.4). A name with more than ten
//! MX records is a permanent error, and no address is looked up for any of
//! its exchangers. The earlier code looked at the first ten and went on.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// Scripted resolver: TXT and MX per name, addresses per exchanger. Counts
/// every address lookup so a test can prove none was made.
#[derive(Default)]
struct MxDns {
	txt: HashMap<String, Vec<String>>,
	mx: HashMap<String, Vec<String>>,
	addresses: HashMap<String, Vec<IpAddr>>,
	address_lookups: AtomicUsize,
}

impl DnsLookup for MxDns {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let result = Ok(self.txt.get(name).cloned().unwrap_or_default());
		Box::pin(async move { result })
	}
	fn addresses(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsFailure>> + Send + '_>> {
		self.address_lookups.fetch_add(1, Ordering::SeqCst);
		let result = Ok(self.addresses.get(name).cloned().unwrap_or_default());
		Box::pin(async move { result })
	}
	fn mx(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let result = Ok(self.mx.get(name).cloned().unwrap_or_default());
		Box::pin(async move { result })
	}
}

/// Gives `domain` the MX names `mx0.<domain>` .. `mx{count-1}.<domain>`.
/// Exchanger `i` resolves to `198.51.100.{i+1}`.
fn add_mx(dns: &mut MxDns, domain: &str, count: usize) {
	let mut names = Vec::new();
	for i in 0..count {
		let exchanger = format!("mx{i}.{domain}");
		dns.addresses.insert(
			exchanger.clone(),
			vec![format!("198.51.100.{}", i + 1).parse().expect("ip")],
		);
		names.push(exchanger);
	}
	dns.mx.insert(domain.to_string(), names);
}

async fn evaluate(dns: &MxDns, from_ip: &str) -> SpfOutcome {
	check_host(
		dns,
		from_ip.parse().expect("ip"),
		"example.org",
		"alice@example.org",
		"example.org",
	)
	.await
}

#[tokio::test]
async fn exactly_ten_mx_names_are_all_checked() {
	// Ten exchangers is within the limit. The sender matches the tenth, so
	// the evaluation must reach it and pass.
	let mut dns = MxDns::default();
	dns.txt.insert(
		"example.org".to_string(),
		vec!["v=spf1 mx -all".to_string()],
	);
	add_mx(&mut dns, "example.org", 10);
	assert_eq!(evaluate(&dns, "198.51.100.10").await, SpfOutcome::Pass);
}

#[tokio::test]
async fn eleven_mx_names_with_sender_at_the_first_is_permerror() {
	// The sender matches the first exchanger, which the old code would
	// have accepted. More than ten names is a permerror regardless.
	let mut dns = MxDns::default();
	dns.txt.insert(
		"example.org".to_string(),
		vec!["v=spf1 mx -all".to_string()],
	);
	add_mx(&mut dns, "example.org", 11);
	assert_eq!(evaluate(&dns, "198.51.100.1").await, SpfOutcome::PermError);
}

#[tokio::test]
async fn eleven_mx_names_without_a_match_is_permerror() {
	// No exchanger matches. Before the fix this was `fail` from the
	// trailing `-all`; the record is malformed, so it is a permerror.
	let mut dns = MxDns::default();
	dns.txt.insert(
		"example.org".to_string(),
		vec!["v=spf1 mx -all".to_string()],
	);
	add_mx(&mut dns, "example.org", 11);
	assert_eq!(evaluate(&dns, "192.0.2.1").await, SpfOutcome::PermError);
}

#[tokio::test]
async fn eleven_mx_names_make_no_address_lookup() {
	// The limit is checked before any exchanger is resolved to addresses.
	let mut dns = MxDns::default();
	dns.txt.insert(
		"example.org".to_string(),
		vec!["v=spf1 mx -all".to_string()],
	);
	add_mx(&mut dns, "example.org", 11);
	assert_eq!(evaluate(&dns, "198.51.100.1").await, SpfOutcome::PermError);
	assert_eq!(dns.address_lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn include_of_a_domain_with_eleven_mx_names_is_permerror() {
	// The permerror from the included record must reach the outer
	// evaluation, not be turned into a plain non-match.
	let mut dns = MxDns::default();
	dns.txt.insert(
		"example.org".to_string(),
		vec!["v=spf1 include:inc.example.org -all".to_string()],
	);
	dns.txt.insert(
		"inc.example.org".to_string(),
		vec!["v=spf1 mx -all".to_string()],
	);
	add_mx(&mut dns, "inc.example.org", 11);
	assert_eq!(evaluate(&dns, "198.51.100.1").await, SpfOutcome::PermError);
}
