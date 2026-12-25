use super::*;
use std::collections::HashMap;
use std::pin::Pin;

pub(super) struct TxtDns {
	pub(super) records: HashMap<String, Vec<String>>,
	pub(super) fail: bool,
}

impl DnsLookup for TxtDns {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let result = if self.fail {
			Err(DnsFailure::Temporary)
		} else {
			Ok(self.records.get(name).cloned().unwrap_or_default())
		};
		Box::pin(async move { result })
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

pub(super) fn dns(records: &[(&str, &str)]) -> TxtDns {
	let mut map: HashMap<String, Vec<String>> = HashMap::new();
	for (name, value) in records {
		map.entry(name.to_string())
			.or_default()
			.push(value.to_string());
	}
	TxtDns {
		records: map,
		fail: false,
	}
}

fn dkim_pass(domain: &str) -> Vec<DkimResult> {
	vec![DkimResult {
		outcome: DkimOutcome::Pass,
		domain: Some(domain.to_string()),
	}]
}

#[test]
fn extracts_from_domain() {
	assert_eq!(
		from_domain(b"From: Alice <alice@Example.ORG>\r\n\r\nbody"),
		Some("example.org".to_string())
	);
	assert_eq!(
		from_domain(b"Subject: x\r\nFrom: bob@example.org\r\n\r\n"),
		Some("example.org".to_string())
	);
	assert_eq!(
		from_domain(b"From: folded\r\n <carol@example.org>\r\n\r\n"),
		Some("example.org".to_string())
	);
}

#[test]
fn duplicate_from_headers_refuse_extraction() {
	let raw = b"From: a@one.example\r\nFrom: b@two.example\r\n\r\nbody";
	assert_eq!(from_domain(raw), None);
}

#[test]
fn missing_or_malformed_from_is_none() {
	assert_eq!(from_domain(b"Subject: x\r\n\r\nbody"), None);
	assert_eq!(from_domain(b"From: no-address-here\r\n\r\n"), None);
}

#[tokio::test]
async fn aligned_dkim_passes() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject")]);
	let outcome = evaluate(
		&dns,
		"example.org",
		(SpfOutcome::Fail, None),
		&dkim_pass("example.org"),
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[tokio::test]
async fn aligned_spf_passes() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject")]);
	let outcome = evaluate(
		&dns,
		"example.org",
		(SpfOutcome::Pass, Some("mail.example.org")),
		&[],
	)
	.await;
	// Relaxed alignment: mail.example.org aligns with example.org.
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[tokio::test]
async fn strict_spf_alignment_requires_exact_match() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; aspf=s")]);
	let outcome = evaluate(
		&dns,
		"example.org",
		(SpfOutcome::Pass, Some("mail.example.org")),
		&[],
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::Reject);
}

#[tokio::test]
async fn unaligned_with_reject_policy_rejects() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject")]);
	let outcome = evaluate(
		&dns,
		"example.org",
		(SpfOutcome::Pass, Some("elsewhere.example")),
		&dkim_pass("elsewhere.example"),
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::Reject);
}

#[tokio::test]
async fn quarantine_is_quarantined() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=quarantine")]);
	let outcome = evaluate(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn policy_none_records_failure_without_reject() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=none")]);
	let outcome = evaluate(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Fail);
}

#[tokio::test]
async fn no_record_is_none() {
	let dns = dns(&[]);
	let outcome = evaluate(
		&dns,
		"example.org",
		(SpfOutcome::Pass, Some("example.org")),
		&[],
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::None);
}

#[tokio::test]
async fn subdomain_falls_back_to_organizational_policy() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; sp=none")]);
	let outcome = evaluate(&dns, "news.example.org", (SpfOutcome::Fail, None), &[]).await;
	// sp=none applies to the subdomain: fail without reject.
	assert_eq!(outcome, DmarcOutcome::Fail);
}

#[tokio::test]
async fn malformed_record_is_permerror() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=bogus")]);
	let outcome = evaluate(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::PermError);
}

#[tokio::test]
async fn dns_failure_is_temperror() {
	let mut dns = dns(&[]);
	dns.fail = true;
	let outcome = evaluate(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::TempError);
}

#[tokio::test]
async fn pct_100_always_enforces() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; pct=100")]);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 100).await;
	assert_eq!(outcome, DmarcOutcome::Reject);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 1).await;
	assert_eq!(outcome, DmarcOutcome::Reject);
}

#[tokio::test]
async fn pct_0_of_reject_falls_to_quarantine() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; pct=0")]);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 1).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 100).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn evaluate_with_policy_reports_pct_0_reject_as_quarantine() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; pct=0")]);
	let (outcome, published) =
		evaluate_with_policy(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
	assert_eq!(
		published,
		Some(PublishedPolicy {
			policy: "reject",
			subdomain_policy: "reject",
			pct: 0,
		})
	);
}

#[tokio::test]
async fn pct_50_boundary() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; pct=50")]);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 50).await;
	assert_eq!(outcome, DmarcOutcome::Reject);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 51).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn pct_0_of_quarantine_falls_to_none() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=quarantine; pct=0")]);
	// pct=0 samples no message, so no roll reaches the quarantine policy.
	let low_roll = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 1).await;
	let high_roll = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 100).await;
	assert_eq!(low_roll, DmarcOutcome::Fail);
	assert_eq!(high_roll, DmarcOutcome::Fail);
}

#[tokio::test]
async fn evaluate_with_policy_pct_0_quarantine_is_fail() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=quarantine; pct=0")]);
	let (outcome, _) =
		evaluate_with_policy(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Fail);
}

#[tokio::test]
async fn evaluate_with_policy_without_record_returns_none_and_no_policy() {
	let dns = dns(&[]);
	let result = evaluate_with_policy(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(result, (DmarcOutcome::None, None));
}

#[tokio::test]
async fn organizational_sp_quarantine_applies_to_subdomain() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=none; sp=quarantine")]);
	let outcome = evaluate_inner(&dns, "news.example.org", (SpfOutcome::Fail, None), &[], 1).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}

#[tokio::test]
async fn pct_50_quarantine_boundary() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=quarantine; pct=50")]);
	let inside = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 50).await;
	let outside = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 51).await;
	assert_eq!(inside, DmarcOutcome::Quarantine);
	assert_eq!(outside, DmarcOutcome::Fail);
}

#[tokio::test]
async fn pct_sampling_does_not_affect_passing_messages() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=reject; pct=0")]);
	let outcome = evaluate_inner(
		&dns,
		"example.org",
		(SpfOutcome::Fail, None),
		&dkim_pass("example.org"),
		1,
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[tokio::test]
async fn pct_sampling_does_not_affect_policy_none() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=none; pct=0")]);
	let outcome = evaluate_inner(&dns, "example.org", (SpfOutcome::Fail, None), &[], 1).await;
	assert_eq!(outcome, DmarcOutcome::Fail);
}

#[tokio::test]
async fn pct_sampling_follows_the_policy_that_applies() {
	// SPF fails and no DKIM passes, so the policy that applies decides.
	// A subdomain inherits the organizational record through its `sp=`.
	for (from, record, roll, expected) in [
		(
			"sub.example.org",
			"v=DMARC1; p=reject; pct=0",
			1,
			DmarcOutcome::Quarantine,
		),
		(
			"sub.example.org",
			"v=DMARC1; p=none; sp=reject; pct=50",
			50,
			DmarcOutcome::Reject,
		),
		(
			"sub.example.org",
			"v=DMARC1; p=none; sp=reject; pct=50",
			51,
			DmarcOutcome::Quarantine,
		),
		(
			"sub.example.org",
			"v=DMARC1; p=none; sp=quarantine; pct=50",
			50,
			DmarcOutcome::Quarantine,
		),
		(
			"sub.example.org",
			"v=DMARC1; p=none; sp=quarantine; pct=50",
			51,
			DmarcOutcome::Fail,
		),
		(
			"example.org",
			"v=DMARC1; p=quarantine; sp=none",
			1,
			DmarcOutcome::Quarantine,
		),
		(
			"example.org",
			"v=DMARC1; p=reject; sp=none",
			1,
			DmarcOutcome::Reject,
		),
	] {
		let dns = dns(&[("_dmarc.example.org", record)]);
		let outcome = evaluate_inner(&dns, from, (SpfOutcome::Fail, None), &[], roll).await;
		assert_eq!(
			outcome, expected,
			"record {record:?} from {from} with roll {roll}"
		);
	}
}

#[test]
fn a_failed_draw_rolls_1_and_keeps_the_message_in_the_sample() {
	assert_eq!(pct_roll(&[]), 1);
	assert_eq!(pct_roll(&[0]), 1);
	assert_eq!(pct_roll(&[99]), 100);
	assert_eq!(pct_roll(&[100]), 1);
	assert_eq!(pct_roll(&[200, 255, 7]), 8);
	assert_eq!(pct_roll(&[255; 16]), 1);
}

#[tokio::test]
async fn a_failed_draw_preserves_nonzero_policies_and_steps_down_at_zero_pct() {
	for (record, expected) in [
		("v=DMARC1; p=reject; pct=50", DmarcOutcome::Reject),
		("v=DMARC1; p=quarantine; pct=50", DmarcOutcome::Quarantine),
		("v=DMARC1; p=reject; pct=0", DmarcOutcome::Quarantine),
	] {
		let dns = dns(&[("_dmarc.example.org", record)]);
		let outcome = evaluate_detailed(
			&dns,
			"example.org",
			(SpfOutcome::Fail, None),
			&[],
			pct_roll(&[]),
		)
		.await
		.0;
		assert_eq!(outcome, expected, "record {record:?}");
	}
}

#[test]
fn each_sampling_roll_has_two_values_below_200() {
	let mut counts = [0usize; 100];
	for byte in 0..=199 {
		counts[(pct_roll(&[byte]) - 1) as usize] += 1;
	}
	assert!(counts.into_iter().all(|count| count == 2));
}

#[test]
fn sampled_pct_rolls_stay_in_range() {
	for _ in 0..1000 {
		assert!((1..=100).contains(&sample_pct()));
	}
}

// PSL-based organizational domain tests

#[test]
fn psl_two_part_tld_is_handled() {
	assert_eq!(organizational_domain("news.example.co.uk"), "example.co.uk");
	assert_eq!(organizational_domain("mail.example.co.uk"), "example.co.uk");
}

#[test]
fn psl_plain_tld_unchanged() {
	assert_eq!(organizational_domain("example.com"), "example.com");
	assert_eq!(organizational_domain("sub.example.org"), "example.org");
}

#[test]
fn psl_different_co_uk_domains_do_not_align() {
	let a = organizational_domain("victim.co.uk");
	let b = organizational_domain("attacker.co.uk");
	assert_ne!(
		a, b,
		"distinct co.uk registrations must not share org domain"
	);
	assert_eq!(a, "victim.co.uk");
	assert_eq!(b, "attacker.co.uk");
}

#[tokio::test]
async fn relaxed_alignment_uses_psl_for_co_uk() {
	let dns = dns(&[("_dmarc.example.co.uk", "v=DMARC1; p=reject")]);
	let outcome = evaluate(
		&dns,
		"example.co.uk",
		(SpfOutcome::Fail, None),
		&dkim_pass("news.example.co.uk"),
	)
	.await;
	assert_eq!(outcome, DmarcOutcome::Pass);
}

#[test]
fn outcome_keywords_cover_all_variants() {
	assert_eq!(DmarcOutcome::Pass.as_str(), "pass");
	assert_eq!(DmarcOutcome::Reject.as_str(), "fail");
	assert_eq!(DmarcOutcome::Quarantine.as_str(), "fail");
	assert_eq!(DmarcOutcome::Fail.as_str(), "fail");
	assert_eq!(DmarcOutcome::None.as_str(), "none");
	assert_eq!(DmarcOutcome::TempError.as_str(), "temperror");
	assert_eq!(DmarcOutcome::PermError.as_str(), "permerror");
}

#[test]
fn from_domain_rejects_non_utf8_and_spaces() {
	// Invalid UTF-8 in the header block.
	assert_eq!(from_domain(b"From: \xff\xfe@x\r\n\r\n"), None);
	// A space inside the domain is not a valid hostname.
	assert_eq!(from_domain(b"From: a@ex ample.org\r\n\r\n"), None);
}

#[tokio::test]
async fn multiple_dmarc_records_yield_no_policy() {
	let dns = dns(&[
		("_dmarc.example.org", "v=DMARC1; p=reject"),
		("_dmarc.example.org", "v=DMARC1; p=none"),
	]);
	// Two records → as if none published → None.
	let outcome = evaluate(&dns, "example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::None);
}

#[tokio::test]
async fn subdomain_policy_applies_via_org_lookup() {
	// No record on the subdomain; the org domain sp= applies.
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=none; sp=reject")]);
	let outcome = evaluate(&dns, "sub.example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Reject);
}

#[tokio::test]
async fn subdomain_quarantine_policy_applies_via_org_lookup() {
	let dns = dns(&[("_dmarc.example.org", "v=DMARC1; p=none; sp=quarantine")]);
	let outcome = evaluate(&dns, "sub.example.org", (SpfOutcome::Fail, None), &[]).await;
	assert_eq!(outcome, DmarcOutcome::Quarantine);
}
