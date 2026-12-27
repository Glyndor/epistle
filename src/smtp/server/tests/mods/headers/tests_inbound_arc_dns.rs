//! A DNS that fails for a moment leaves the inbound chain unsealed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};

use super::tests_auth::directory_with_password;
use super::tests_inbound_headers::{PLAIN, receive};
use super::*;
use crate::arc::chain::ChainValidation;
use crate::arc::sealer::ArcSealer;
use crate::dkim::test_support::KeyDns;
use crate::smtp::sink::MemorySink;
use crate::smtp::trace::header_values;
use crate::spf::{DnsFailure, DnsLookup};
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// The name the prior forwarder publishes its ARC key under.
const ARC_KEY: &str = "arc._domainkey.prior.example";

/// A resolver that answers as [`KeyDns`] answers, except for the names in
/// `failing`, which fail for a moment the way a busy resolver does.
struct FailingDns {
	inner: KeyDns,
	failing: Vec<String>,
}

impl DnsLookup for FailingDns {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		if self
			.failing
			.iter()
			.any(|failing| failing == "*" || failing == name)
		{
			return Box::pin(async { Err(DnsFailure::Temporary) });
		}
		self.inner.txt(name)
	}

	fn addresses(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsFailure>> + Send + '_>> {
		self.inner.addresses(name)
	}

	fn mx(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		self.inner.mx(name)
	}
}

/// A resolver that answers as `inner` does, except that the first lookup of
/// `name` fails for a moment, the way a busy resolver fails once.
struct FailingOnce {
	inner: FailingDns,
	name: &'static str,
	first: AtomicBool,
}

impl DnsLookup for FailingOnce {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		if name == self.name && self.first.swap(false, Ordering::SeqCst) {
			return Box::pin(async { Err(DnsFailure::Temporary) });
		}
		self.inner.txt(name)
	}

	fn addresses(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsFailure>> + Send + '_>> {
		self.inner.addresses(name)
	}

	fn mx(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		self.inner.mx(name)
	}
}

/// The pieces of the inbound case: the chain of a prior forwarder, the
/// message the sender signed, the DNS that publishes the keys and the key
/// this server seals with.
struct Inbound {
	prior: String,
	original: String,
	dns: FailingDns,
	local: Ed25519KeyPair,
}

/// A new ed25519 key.
fn key() -> Ed25519KeyPair {
	let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).expect("key");
	Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("keypair")
}

/// The TXT record that publishes an ed25519 public key.
fn record(key: &Ed25519KeyPair) -> String {
	format!(
		"v=DKIM1; k=ed25519; p={}",
		base64::engine::general_purpose::STANDARD.encode(key.public_key().as_ref())
	)
}

/// A message signed by the sender and sealed by a prior forwarder, with the
/// DNS that publishes the keys of both and of this server.
fn inbound() -> Inbound {
	let prior_key = key();
	let local = key();
	let mut records = HashMap::from([
		("sender.example".into(), vec!["v=spf1 ~all".into()]),
		(ARC_KEY.into(), vec![record(&prior_key)]),
		(
			"arc._domainkey.mail.example.org".into(),
			vec![record(&local)],
		),
	]);
	let dir = tempfile::tempdir().expect("tempdir");
	let (pem, public) = crate::dkim::generate_key().expect("dkim key");
	let path = dir.path().join("key");
	std::fs::write(&path, pem).expect("write key");
	let signer = crate::dkim::Signer::load("dkim", &path).expect("signer");
	let signature = signer
		.sign("sender.example", PLAIN.as_bytes())
		.expect("signature");
	records.insert("dkim._domainkey.sender.example".into(), vec![public]);
	let original = format!("{signature}{PLAIN}");
	let prior = ArcSealer::new(prior_key, "prior.example", "arc")
		.seal(original.as_bytes(), "spf=pass", &[], ChainValidation::None)
		.expect("prior seal");
	Inbound {
		prior,
		original,
		dns: FailingDns {
			inner: KeyDns(records),
			failing: Vec::new(),
		},
		local,
	}
}

/// The prior chain with the value of its message signature changed, so the
/// chain is broken for good and not merely unreadable.
fn broken(prior: &str) -> String {
	flipped(prior, "ARC-Message-Signature:")
}

/// `text` with the signature value of every `header` line changed, so the
/// signature in it no longer verifies.
fn flipped(text: &str, header: &str) -> String {
	let mut out = String::new();
	for line in text.split_inclusive("\r\n") {
		let Some((head, value)) = line
			.strip_prefix(header)
			.and_then(|rest| rest.split_once("b="))
		else {
			out.push_str(line);
			continue;
		};
		let mut bytes = value.as_bytes().to_vec();
		let flip = bytes.len() / 2;
		bytes[flip] = if bytes[flip] == b'A' { b'B' } else { b'A' };
		out.push_str(header);
		out.push_str(head);
		out.push_str("b=");
		out.push_str(std::str::from_utf8(&bytes).expect("utf8"));
	}
	out
}

/// A server that seals with `local` and resolves through `dns`.
fn server(dns: Arc<dyn DnsLookup>, local: Ed25519KeyPair, sink: Arc<MemorySink>) -> Server {
	Server::new("mail.example.org", sink)
		.with_directory(directory_with_password())
		.with_spf(dns)
		.with_arc_sealer(Arc::new(ArcSealer::new(local, "mail.example.org", "arc")))
}

#[tokio::test]
async fn a_dns_failure_leaves_the_inbound_chain_unsealed() {
	let Inbound {
		prior,
		original,
		dns,
		local,
	} = inbound();
	let dns = Arc::new(FailingDns {
		failing: vec![ARC_KEY.to_string()],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(
		server(dns, local, sink.clone()),
		&format!("{prior}{original}"),
		false,
	)
	.await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	let text = std::str::from_utf8(data).expect("text");
	// The chain of the prior forwarder is left as it was, and no seal of
	// ours joins it: a seal that says `cv=fail` would close the chain for
	// ever, and the chain is not known to be broken.
	assert!(text.contains(&prior), "the prior chain is intact");
	assert_eq!(header_values(data, "ARC-Seal").len(), 1);
	assert!(!text.contains("cv=fail"), "{text}");
	let results = header_values(data, "Authentication-Results");
	assert_eq!(results.len(), 1);
	assert!(
		results[0].contains("dkim=pass header.d=sender.example"),
		"{results:?}"
	);
	let chain = crate::arc::chain::extract(data)
		.expect("chain")
		.expect("present");
	assert_eq!(chain.len(), 1);
	assert_eq!(
		crate::arc::signature::parse_seal(&chain[0].seal)
			.expect("seal")
			.chain_validation,
		ChainValidation::None
	);
}

#[tokio::test]
async fn a_broken_chain_is_sealed_with_cv_fail() {
	let Inbound {
		prior,
		original,
		dns,
		local,
	} = inbound();
	let prior = broken(&prior);
	let sink = Arc::new(MemorySink::new());
	receive(
		server(Arc::new(dns), local, sink.clone()),
		&format!("{prior}{original}"),
		false,
	)
	.await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	let text = std::str::from_utf8(data).expect("text");
	assert!(text.contains("cv=fail"), "{text}");
	let chain = crate::arc::chain::extract(data)
		.expect("chain")
		.expect("present");
	assert_eq!(chain.len(), 2);
	assert_eq!(
		crate::arc::signature::parse_seal(&chain[1].seal)
			.expect("seal")
			.chain_validation,
		ChainValidation::Fail
	);
}

#[tokio::test]
async fn a_broken_newest_signature_with_temporary_dns_failure_is_not_sealed() {
	let Inbound {
		prior,
		original,
		dns,
		local,
	} = inbound();
	let prior = broken(&prior);
	let dns = Arc::new(FailingDns {
		failing: vec![ARC_KEY.to_string()],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(
		server(dns, local, sink.clone()),
		&format!("{prior}{original}"),
		false,
	)
	.await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	assert_eq!(header_values(data, "ARC-Seal").len(), 1);
	assert!(!std::str::from_utf8(data).expect("text").contains("cv=fail"));
}

#[tokio::test]
async fn a_temporary_failure_on_an_older_hop_does_not_hide_a_broken_seal() {
	let Inbound {
		prior,
		original,
		mut dns,
		local,
	} = inbound();
	let newest_key = key();
	dns.inner.0.insert(
		"arc._domainkey.newer.example".into(),
		vec![record(&newest_key)],
	);
	let chain = crate::arc::chain::extract(prior.as_bytes())
		.expect("chain")
		.expect("present");
	// The newest hop is sealed correctly, and then its seal is changed, so
	// its key resolves and its signature fails.
	let newer = ArcSealer::new(newest_key, "newer.example", "arc");
	let newest_hop = flipped(
		&newer
			.seal(
				original.as_bytes(),
				"spf=pass",
				&chain,
				ChainValidation::Pass,
			)
			.expect("second seal"),
		"ARC-Seal:",
	);
	let prior = format!("{newest_hop}{prior}{original}");
	let dns = Arc::new(FailingDns {
		failing: vec![ARC_KEY.to_string()],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(server(dns, local, sink.clone()), &prior, false).await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	let text = std::str::from_utf8(data).expect("text");
	assert!(text.contains("cv=fail"), "{text}");
	let chain = crate::arc::chain::extract(data)
		.expect("chain")
		.expect("present");
	assert_eq!(chain.len(), 3);
	assert_eq!(
		crate::arc::signature::parse_seal(&chain[2].seal)
			.expect("seal")
			.chain_validation,
		ChainValidation::Fail
	);
}

#[tokio::test]
async fn an_oldest_key_temporary_failure_leaves_both_hops_unsealed() {
	let Inbound {
		prior,
		original,
		mut dns,
		local,
	} = inbound();
	let newest_key = key();
	dns.inner.0.insert(
		"arc._domainkey.newer.example".into(),
		vec![record(&newest_key)],
	);
	let chain = crate::arc::chain::extract(prior.as_bytes())
		.expect("chain")
		.expect("present");
	let newer = ArcSealer::new(newest_key, "newer.example", "arc");
	let prior = format!(
		"{}{prior}{original}",
		newer
			.seal(
				original.as_bytes(),
				"spf=pass",
				&chain,
				ChainValidation::Pass
			)
			.expect("second seal")
	);
	let dns = Arc::new(FailingDns {
		failing: vec![ARC_KEY.to_string()],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(server(dns, local, sink.clone()), &prior, false).await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	assert_eq!(header_values(data, "ARC-Seal").len(), 2);
	assert!(!std::str::from_utf8(data).expect("text").contains("cv=fail"));
}

#[tokio::test]
async fn a_message_without_a_chain_is_sealed_with_cv_none() {
	let Inbound {
		original,
		dns,
		local,
		..
	} = inbound();
	let sink = Arc::new(MemorySink::new());
	receive(server(Arc::new(dns), local, sink.clone()), &original, false).await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	let text = std::str::from_utf8(data).expect("text");
	assert!(text.contains("cv=none"), "{text}");
	let chain = crate::arc::chain::extract(data)
		.expect("chain")
		.expect("present");
	assert_eq!(chain.len(), 1);
	assert_eq!(
		crate::arc::signature::parse_seal(&chain[0].seal)
			.expect("seal")
			.chain_validation,
		ChainValidation::None
	);
}

#[tokio::test]
async fn a_message_without_a_chain_is_sealed_when_the_keys_cannot_be_read() {
	let Inbound {
		original,
		dns,
		local,
		..
	} = inbound();
	// The sender's SPF record still answers, or the message would be
	// refused before the seal; the keys of the signature and of the seal
	// do not, and an absent chain needs neither.
	let dns = Arc::new(FailingDns {
		failing: vec![
			"dkim._domainkey.sender.example".into(),
			"arc._domainkey.mail.example.org".into(),
		],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(server(dns, local, sink.clone()), &original, false).await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	assert_eq!(header_values(data, "ARC-Seal").len(), 1);
	assert!(std::str::from_utf8(data).expect("text").contains("cv=none"));
}

#[tokio::test]
async fn a_message_signature_key_that_fails_once_leaves_the_one_hop_chain_as_it_came() {
	let Inbound {
		prior,
		original,
		dns,
		local,
	} = inbound();
	// The first lookup of the prior hop's key is the one the message signature
	// needs; it fails once, and the lookup for the seal, which has the same
	// name, answers.
	let dns = Arc::new(FailingOnce {
		inner: dns,
		name: ARC_KEY,
		first: AtomicBool::new(true),
	});
	let sink = Arc::new(MemorySink::new());
	receive(
		server(dns, local, sink.clone()),
		&format!("{prior}{original}"),
		false,
	)
	.await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	let text = std::str::from_utf8(data).expect("text");
	assert_eq!(header_values(data, "ARC-Seal").len(), 1);
	assert!(!text.contains("cv=fail"), "{text}");
	let stored = crate::arc::chain::extract(data)
		.expect("chain")
		.expect("present");
	let came = crate::arc::chain::extract(prior.as_bytes())
		.expect("chain")
		.expect("present");
	assert_eq!(stored.len(), 1);
	assert_eq!(stored[0].seal, came[0].seal);
	assert_eq!(stored[0].message_signature, came[0].message_signature);
}

#[tokio::test]
async fn a_first_seal_claiming_pass_is_sealed_with_cv_fail_without_dns() {
	let Inbound {
		prior,
		original,
		dns,
		local,
	} = inbound();
	let prior = prior.replacen("cv=none", "cv=pass", 1);
	let dns = Arc::new(FailingDns {
		failing: vec![ARC_KEY.to_string()],
		..dns
	});
	let sink = Arc::new(MemorySink::new());
	receive(
		server(dns, local, sink.clone()),
		&format!("{prior}{original}"),
		false,
	)
	.await;
	let messages = sink.messages();
	assert_eq!(messages.len(), 1);
	let data = &messages[0].data;
	assert_eq!(header_values(data, "ARC-Seal").len(), 2);
	assert!(std::str::from_utf8(data).expect("text").contains("cv=fail"));
}
