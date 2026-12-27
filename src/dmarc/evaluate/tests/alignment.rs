//! Alignment compares the A-label of each identifier with the A-label of the
//! From domain, so an internationalised From matches its punycode signature.

use super::base::dns;
use super::*;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

/// A resolver that answers from `records`, fails the names in `failing` with a
/// temporary error, and counts the lookups that are open at once.
#[derive(Default)]
struct Probe {
	records: HashMap<String, String>,
	failing: Vec<String>,
	open: AtomicUsize,
	peak: AtomicUsize,
}

impl DnsLookup for Probe {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
		self.peak.fetch_max(open, Ordering::SeqCst);
		let result = if self.failing.iter().any(|failing| failing == name) {
			Err(DnsFailure::Temporary)
		} else {
			Ok(self
				.records
				.get(name)
				.cloned()
				.map(|record| vec![record])
				.unwrap_or_default())
		};
		let mut answered = false;
		Box::pin(async move {
			// The answer comes on the second poll, so a caller that waits on
			// several lookups has them open together.
			std::future::poll_fn(|cx| {
				if answered {
					return Poll::Ready(());
				}
				answered = true;
				cx.waker().wake_by_ref();
				Poll::Pending
			})
			.await;
			self.open.fetch_sub(1, Ordering::SeqCst);
			result
		})
	}

	fn addresses(
		&self,
		_name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, DnsFailure>> + Send + '_>> {
		Box::pin(async { Ok(Vec::new()) })
	}

	fn mx(
		&self,
		_name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

fn probe_dns(records: &[(&str, &str)], failing: &[&str]) -> Probe {
	Probe {
		records: records
			.iter()
			.map(|(name, value)| (name.to_string(), value.to_string()))
			.collect(),
		failing: failing.iter().map(|name| name.to_string()).collect(),
		..Probe::default()
	}
}

#[tokio::test]
async fn an_internationalised_from_domain_aligns_with_its_a_label_signature() {
	let policy = "v=DMARC1; p=reject";
	let dns = dns(&[
		("_dmarc.xn--bcher-kva.example", policy),
		("_dmarc.bücher.example", policy),
	]);
	let dkim = [DkimResult {
		outcome: DkimOutcome::Pass,
		domain: Some("xn--bcher-kva.example".to_string()),
	}];
	let outcome = evaluate_detailed(&dns, "bücher.example", (SpfOutcome::None, None), &dkim, 100)
		.await
		.0;
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[tokio::test]
async fn several_domains_apply_the_strictest_policy_among_those_that_fail() {
	let dns = dns(&[
		("_dmarc.one.example", "v=DMARC1; p=quarantine"),
		("_dmarc.two.example", "v=DMARC1; p=reject"),
	]);
	let domains = [
		"one.example".to_string(),
		"two.example".to_string(),
		"none.example".to_string(),
	];
	let (outcome, policy) = evaluate_domains(&dns, &domains, (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Reject);
	assert_eq!(policy.map(|published| published.policy), Some("reject"));
}

#[tokio::test]
async fn a_domain_without_a_record_does_not_apply_among_several() {
	let dns = dns(&[("_dmarc.one.example", "v=DMARC1; p=quarantine")]);
	let domains = ["none.example".to_string(), "one.example".to_string()];
	let (outcome, _) = evaluate_domains(&dns, &domains, (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn several_domains_that_pass_or_have_no_record_pass() {
	let dns = dns(&[("_dmarc.one.example", "v=DMARC1; p=reject")]);
	let dkim = [DkimResult {
		outcome: DkimOutcome::Pass,
		domain: Some("one.example".to_string()),
	}];
	let domains = ["one.example".to_string(), "two.example".to_string()];
	let (outcome, _) = evaluate_domains(&dns, &domains, (SpfOutcome::None, None), &dkim).await;
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[tokio::test]
async fn several_domains_are_looked_up_together() {
	let dns = probe_dns(&[], &[]);
	let domains = [
		"a.example".to_string(),
		"b.example".to_string(),
		"c.example".to_string(),
	];
	evaluate_domains(&dns, &domains, (SpfOutcome::None, None), &[]).await;
	assert!(
		dns.peak.load(Ordering::SeqCst) > 1,
		"the lookups of the domains are open together"
	);
}

#[tokio::test]
async fn a_quarantine_outranks_a_temporary_lookup_failure() {
	let dns = probe_dns(
		&[("_dmarc.quarantine.example", "v=DMARC1; p=quarantine")],
		&["_dmarc.broken.example"],
	);
	let domains = [
		"broken.example".to_string(),
		"quarantine.example".to_string(),
	];
	let (outcome, _) = evaluate_domains(&dns, &domains, (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn a_passing_domain_is_not_held_back_by_a_temporary_lookup_failure() {
	let dns = probe_dns(
		&[("_dmarc.pass.example", "v=DMARC1; p=reject")],
		&["_dmarc.broken.example"],
	);
	let domains = ["broken.example".to_string(), "pass.example".to_string()];
	let dkim = [DkimResult {
		outcome: DkimOutcome::Pass,
		domain: Some("pass.example".to_string()),
	}];
	let (outcome, _) = evaluate_domains(&dns, &domains, (SpfOutcome::None, None), &dkim).await;
	assert_eq!(outcome, DmarcOutcome::Pass);
}
