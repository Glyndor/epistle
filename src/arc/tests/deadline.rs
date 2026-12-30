//! What one validation costs: its time and its lookups.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::validate::{WALK_LIMIT, validate_checked};
use crate::spf::{DnsFailure, DnsLookup};

type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// A resolver that counts its key lookups and answers each after `delay`.
struct SlowDns {
	delay: std::time::Duration,
	lookups: AtomicUsize,
}

impl SlowDns {
	fn new(delay: std::time::Duration) -> Self {
		Self {
			delay,
			lookups: AtomicUsize::new(0),
		}
	}
}

impl DnsLookup for SlowDns {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		self.lookups.fetch_add(1, Ordering::SeqCst);
		Box::pin(async move {
			tokio::time::sleep(self.delay).await;
			Err(DnsFailure::Temporary)
		})
	}
	fn addresses(&self, _name: &str) -> Fut<'_, Vec<IpAddr>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

/// A chain of `instances` instances whose newest message signature matches
/// the body, so every seal's key is looked up.
fn chain(instances: u32) -> Vec<u8> {
	let rng = ring::rand::SystemRandom::new();
	let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
	let key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse");
	let message: &[u8] = b"From: alice@example.org\r\nSubject: hi\r\n\r\nHello\r\n";
	let mut headers = String::new();
	for instance in 1..=instances {
		let cv = if instance == 1 { "none" } else { "pass" };
		let ams =
			super::super::ams::build(&key, instance, "example.org", "arc1", message).expect("ams");
		headers.push_str(&format!(
			"ARC-Seal: i={instance}; a=ed25519-sha256; cv={cv}; d=example.org; s=arc1; b=AAAA\r\n\
{ams}ARC-Authentication-Results: i={instance}; example.org; spf=pass\r\n"
		));
	}
	let mut raw = headers.into_bytes();
	raw.extend_from_slice(message);
	raw
}

#[tokio::test(start_paused = true)]
async fn a_slow_name_server_costs_one_deadline_for_the_whole_chain() {
	let dns = SlowDns::new(WALK_LIMIT / 4);
	let raw = chain(20);
	assert_eq!(
		validate_checked(&dns, &raw).await,
		Err(DnsFailure::Temporary)
	);
	assert!(dns.lookups.load(Ordering::SeqCst) <= 5);
}
