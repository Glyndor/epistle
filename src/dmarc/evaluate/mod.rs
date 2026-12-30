//! DMARC evaluation: alignment of SPF/DKIM results with the From domain.

use std::pin::Pin;
use std::task::Poll;

use crate::dkim::{DkimOutcome, DkimResult};
use crate::spf::{DnsFailure, DnsLookup, SpfOutcome};

use super::author;
use super::record::{Alignment, Policy, Record};

/// DMARC outcome for `Authentication-Results` and policy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcOutcome {
	/// Either SPF or DKIM passed and was aligned with the RFC5322.From
	/// domain under the record's alignment mode.
	Pass,
	/// Failed with the record requesting rejection.
	Reject,
	/// Failed with the record asking for quarantine: the message is accepted and filed as spam.
	Quarantine,
	/// Failed but the record requests no action.
	Fail,
	/// No DMARC record was found (or one was found but the strict
	/// single-record rule of RFC 7489 §6.6.3 forbade it): DMARC does not
	/// apply.
	None,
	/// A transient error prevented evaluation, typically a DNS lookup
	/// failure. The verifier should be retried later.
	TempError,
	/// A permanent error prevented evaluation: the published record is
	/// malformed or otherwise unusable.
	PermError,
}

impl DmarcOutcome {
	/// Keyword for `Authentication-Results`.
	pub fn as_str(self) -> &'static str {
		match self {
			DmarcOutcome::Pass => "pass",
			DmarcOutcome::Reject | DmarcOutcome::Quarantine | DmarcOutcome::Fail => "fail",
			DmarcOutcome::None => "none",
			DmarcOutcome::TempError => "temperror",
			DmarcOutcome::PermError => "permerror",
		}
	}
}

/// Extract the domain of the RFC5322.From header from a raw message.
/// Multiple From headers, a From naming more than one domain, or no
/// parseable address yield `None` (see [`super::author::author_domain`]).
pub fn from_domain(raw: &[u8]) -> Option<String> {
	match author::author_domain(raw) {
		author::AuthorDomain::One(domain) => Some(domain),
		author::AuthorDomain::Missing
		| author::AuthorDomain::Unreadable
		| author::AuthorDomain::Multiple(_)
		| author::AuthorDomain::TooManyDomains(_) => None,
	}
}

/// The policy a domain published, as the record that was evaluated states it,
/// so the aggregate report can quote it (RFC 7489 appendix C,
/// `PolicyPublishedType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedPolicy {
	/// The record's `p=` value: `none`, `quarantine` or `reject`.
	pub policy: &'static str,
	/// The record's `sp=` value, or its `p=` value when the record carries
	/// no `sp=` (RFC 7489 section 6.3).
	pub subdomain_policy: &'static str,
	/// The record's `pct=` value: how much of the failing mail the policy
	/// is applied to.
	pub pct: u8,
}

/// The identifiers that aligned with the From domain under the record that was
/// evaluated. Both are false when no record applied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Aligned {
	/// The SPF result was a pass for a domain that aligned with the From.
	pub spf: bool,
	/// A DKIM signature passed and was signed for a domain that aligned.
	pub dkim: bool,
}

/// Evaluate DMARC for a message: `from_domain` is the RFC5322.From domain,
/// `spf` the SPF result with the domain it was evaluated on.
pub async fn evaluate(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
) -> DmarcOutcome {
	evaluate_inner(dns, from_domain, spf, dkim, sample_pct()).await
}

/// Evaluate DMARC for one From domain and report the policy the record
/// published and which identifiers aligned, so the aggregate report can state
/// both.
pub async fn evaluate_aligned(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
) -> (DmarcOutcome, Option<PublishedPolicy>, Aligned) {
	evaluate_full(dns, from_domain, spf, dkim, sample_pct()).await
}

/// The DMARC outcome of a message whose From names several domains. The
/// policy of each domain is evaluated, all of them together, and the strictest
/// of the outcomes is applied. A domain with no record does not apply, and a
/// domain whose lookup fails temporarily ranks below one that passes, so a
/// message another domain passes is not held back by that failure. Returns
/// that outcome and the policy of the domain it came from.
pub async fn evaluate_domains(
	dns: &dyn DnsLookup,
	domains: &[String],
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
) -> (DmarcOutcome, Option<PublishedPolicy>) {
	let evaluations: Vec<_> = domains
		.iter()
		.map(|domain| evaluate_full(dns, domain, spf, dkim, sample_pct()))
		.collect();
	let mut chosen: Option<(DmarcOutcome, Option<PublishedPolicy>)> = None;
	for (outcome, published, _) in join_all(evaluations).await {
		let stricter = match chosen {
			None => true,
			Some((best, _)) => strictness(outcome) > strictness(best),
		};
		if stricter {
			chosen = Some((outcome, published));
		}
	}
	chosen.unwrap_or((DmarcOutcome::None, None))
}

/// How strictly an outcome is applied, the strictest highest. A transient
/// error ranks below a pass: it says nothing about the policy of the domain.
fn strictness(outcome: DmarcOutcome) -> u8 {
	match outcome {
		DmarcOutcome::Reject => 6,
		DmarcOutcome::Quarantine => 5,
		DmarcOutcome::Fail => 4,
		DmarcOutcome::PermError => 3,
		DmarcOutcome::Pass => 2,
		DmarcOutcome::TempError => 1,
		DmarcOutcome::None => 0,
	}
}

/// Polls every future to completion on the current task and returns their
/// outputs in order. The futures borrow what they need, so no task is spawned.
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
	let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
	let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
	std::future::poll_fn(|cx| {
		let mut pending = false;
		for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
			if output.is_none() {
				match future.as_mut().poll(cx) {
					Poll::Ready(value) => *output = Some(value),
					Poll::Pending => pending = true,
				}
			}
		}
		if pending {
			Poll::Pending
		} else {
			Poll::Ready(())
		}
	})
	.await;
	outputs.into_iter().flatten().collect()
}

/// Evaluate DMARC and report the policy the record published, so the
/// aggregate report can state it. The policy is `None` when no record
/// applied: nothing was published, so nothing can be quoted.
pub async fn evaluate_with_policy(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
) -> (DmarcOutcome, Option<PublishedPolicy>) {
	evaluate_detailed(dns, from_domain, spf, dkim, sample_pct()).await
}

/// Draws a random number in [1, 100] for pct= sampling.
fn sample_pct() -> u8 {
	use ring::rand::{SecureRandom, SystemRandom};
	let rng = SystemRandom::new();
	let mut buf = [0u8; 16];
	// A failed draw yields the smallest roll, which lies inside every sample
	// above zero and therefore never weakens the published policy.
	if rng.fill(&mut buf).is_ok() {
		pct_roll(&buf)
	} else {
		pct_roll(&[])
	}
}

/// The sampling roll in [1, 100]. Bytes 200–255 are skipped because 256 is
/// not divisible by 100, and including them would favour the low rolls.
/// No usable byte (including a failed draw) yields 1, putting the message
/// inside every sample above zero so a failed draw never weakens a policy.
fn pct_roll(bytes: &[u8]) -> u8 {
	bytes
		.iter()
		.copied()
		.find(|byte| *byte < 200)
		.map_or(1, |byte| (byte % 100) + 1)
}

/// Testable inner evaluator that accepts an explicit pct roll (1–100).
async fn evaluate_inner(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
	pct_roll: u8,
) -> DmarcOutcome {
	evaluate_detailed(dns, from_domain, spf, dkim, pct_roll)
		.await
		.0
}

/// The evaluation and the policy the evaluated record published.
async fn evaluate_detailed(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
	pct_roll: u8,
) -> (DmarcOutcome, Option<PublishedPolicy>) {
	let (outcome, published, _) = evaluate_full(dns, from_domain, spf, dkim, pct_roll).await;
	(outcome, published)
}

/// The evaluation, the policy the evaluated record published and the
/// identifiers that aligned.
async fn evaluate_full(
	dns: &dyn DnsLookup,
	from_domain: &str,
	spf: (SpfOutcome, Option<&str>),
	dkim: &[DkimResult],
	pct_roll: u8,
) -> (DmarcOutcome, Option<PublishedPolicy>, Aligned) {
	let from_domain =
		author::a_label(from_domain).unwrap_or_else(|| from_domain.to_ascii_lowercase());
	let from_domain = from_domain.as_str();
	let (record, applied_policy) = match fetch_record(dns, from_domain).await {
		Ok(Some(found)) => found,
		Ok(None) => return (DmarcOutcome::None, None, Aligned::default()),
		Err(outcome) => return (outcome, None, Aligned::default()),
	};
	let published = PublishedPolicy {
		policy: record.policy.as_str(),
		subdomain_policy: record.subdomain_policy.as_str(),
		pct: record.pct,
	};

	let dkim_aligned = dkim.iter().any(|result| {
		result.outcome == DkimOutcome::Pass
			&& result
				.domain
				.as_deref()
				.is_some_and(|d| aligned(record.dkim_alignment, d, from_domain))
	});
	let spf_aligned = spf.0 == SpfOutcome::Pass
		&& spf
			.1
			.is_some_and(|domain| aligned(record.spf_alignment, domain, from_domain));

	let aligned = Aligned {
		spf: spf_aligned,
		dkim: dkim_aligned,
	};
	if dkim_aligned || spf_aligned {
		return (DmarcOutcome::Pass, Some(published), aligned);
	}
	let not_sampled = record.pct < 100 && pct_roll > record.pct;
	let outcome = match applied_policy {
		Policy::None => DmarcOutcome::Fail,
		// RFC 7489 §6.6.4 applies the next lower policy outside the pct sample:
		// reject falls to quarantine, and quarantine falls to none.
		Policy::Quarantine => {
			if not_sampled {
				DmarcOutcome::Fail
			} else {
				DmarcOutcome::Quarantine
			}
		}
		Policy::Reject => {
			if not_sampled {
				DmarcOutcome::Quarantine
			} else {
				DmarcOutcome::Reject
			}
		}
	};
	(outcome, Some(published), aligned)
}

/// Fetch `_dmarc.<domain>`, falling back to the organizational domain for
/// subdomains. Returns the record plus the policy that applies.
async fn fetch_record(
	dns: &dyn DnsLookup,
	domain: &str,
) -> Result<Option<(Record, Policy)>, DmarcOutcome> {
	if let Some(record) = lookup(dns, domain).await? {
		let policy = record.policy;
		return Ok(Some((record, policy)));
	}
	let organizational = organizational_domain(domain);
	if organizational != domain
		&& let Some(record) = lookup(dns, &organizational).await?
	{
		let policy = record.subdomain_policy;
		return Ok(Some((record, policy)));
	}
	Ok(None)
}

async fn lookup(dns: &dyn DnsLookup, domain: &str) -> Result<Option<Record>, DmarcOutcome> {
	let name = format!("_dmarc.{domain}");
	let texts = match dns.txt(&name).await {
		Ok(texts) => texts,
		Err(DnsFailure::Temporary) => return Err(DmarcOutcome::TempError),
	};
	let mut records = texts.iter().filter_map(|text| super::record::parse(text));
	match records.next() {
		None => Ok(None),
		Some(parsed) => {
			// Multiple DMARC records mean none applies (section 6.6.3).
			if records.next().is_some() {
				return Ok(None);
			}
			parsed.map(Some).map_err(|()| DmarcOutcome::PermError)
		}
	}
}

/// Identifier alignment (RFC 7489 section 3.1).
fn aligned(mode: Alignment, identifier: &str, from_domain: &str) -> bool {
	let identifier = author::a_label(identifier).unwrap_or_else(|| identifier.to_ascii_lowercase());
	let from_domain =
		author::a_label(from_domain).unwrap_or_else(|| from_domain.to_ascii_lowercase());
	match mode {
		Alignment::Strict => identifier == from_domain,
		Alignment::Relaxed => {
			organizational_domain(&identifier) == organizational_domain(&from_domain)
		}
	}
}

/// Return the organizational (registrable) domain using the Mozilla PSL.
/// Falls back to the rightmost two labels when the PSL returns no result.
/// `pub(crate)` so the report sender can compare the `rua=` domain to the
/// policy domain for the external-destination check (RFC 7489 §7.1).
pub(crate) fn organizational_domain(domain: &str) -> String {
	use psl::Psl;
	let domain = author::a_label(domain).unwrap_or_else(|| domain.to_ascii_lowercase());
	if let Some(d) = psl::List.domain(domain.as_bytes())
		&& let Ok(s) = std::str::from_utf8(d.as_bytes())
	{
		return s.to_ascii_lowercase();
	}
	// Fallback: two-label heuristic (covers plain TLDs like .com, .org). A
	// domain of at most two labels is its own organisational domain.
	let labels: Vec<&str> = domain.split('.').collect();
	labels[labels.len().saturating_sub(2)..].join(".")
}

#[cfg(test)]
mod tests;
