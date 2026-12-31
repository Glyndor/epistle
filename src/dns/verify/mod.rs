//! What `epistle verify-dns` and `GET /api/v1/dns/verify` both do: ask the live
//! DNS about the hostname and each hosted domain and report the drift from
//! the records the configuration needs.
//!
//! The expected records are the ones [`crate::dns::desired`] computes, the set
//! `epistle dns-records` prints, so what is checked is what is told to
//! publish. A [`Plan`] is computed first, which reads the keys and the
//! certificate, and then run against a resolver.
//!
//! The command prints each group as it finishes, so it calls the per-group
//! functions; the route calls [`verify`]. Both build the JSON from the same
//! [`Report`] values, so the two cannot answer differently.

mod concurrent;
mod judge;
mod plan;

pub use judge::{check_domain_plan, check_host_plan};
pub use plan::{DomainPlan, HostPlan, Plan};

use serde_json::{Value, json};

use crate::config::Config;
use crate::dns::{Check, Outcome, Status};
use crate::spf::DnsLookup;

/// Most values one check lists as found.
const MOST_FOUND: usize = 256;

/// Most characters of one found value.
const MOST_FOUND_CHARS: usize = 4096;

/// One checked record, with the value to publish and what the resolver
/// answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
	/// The label, the name, the outcome and its description.
	pub check: Check,
	/// The record type, such as `MX` or `TXT`; `PTR` for a reverse record.
	pub record_type: String,
	/// The value to publish, a TXT value unsplit, as `epistle dns-records`
	/// prints it. `None` when the configuration names no value.
	pub expected: Option<String>,
	/// The values the resolver returned, empty when it answered that there
	/// are none. `None` when the record was not looked up or its lookup
	/// failed.
	pub found: Option<Vec<String>>,
	/// Whether mail breaks without the record.
	pub required: bool,
	/// Whether the operator can publish it in the domain's zone: only the
	/// provider of the IP sets a PTR.
	pub publishable: bool,
}

impl Finding {
	fn new(
		check: Check,
		record_type: &str,
		expected: Option<String>,
		found: Option<Vec<String>>,
	) -> Self {
		let required = matches!(
			check.kind.as_str(),
			"MX" | "SPF" | "DMARC" | "A" | "AAAA" | "A/AAAA"
		) || check.kind.starts_with("DKIM ")
			|| check.kind.starts_with("PTR ");
		let found = found.map(|values| {
			values
				.into_iter()
				.take(MOST_FOUND)
				.map(|value| {
					// The resolver gives the root target of a null MX as empty.
					if value.is_empty() && record_type == "MX" {
						".".to_string()
					} else {
						value.chars().take(MOST_FOUND_CHARS).collect()
					}
				})
				.collect()
		});
		Finding {
			publishable: record_type != "PTR",
			record_type: record_type.to_string(),
			required,
			check,
			expected,
			found,
		}
	}

	fn json(&self) -> Value {
		json!({
			"kind": self.check.kind, "name": self.check.name,
			"status": status_name(&self.check.status), "detail": self.check.detail,
			"type": self.record_type, "expected": self.expected, "found": self.found,
			"required": self.required, "publishable": self.publishable,
		})
	}
}

/// The checks of the mail hostname or of one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
	/// The hostname or the domain the checks are about.
	pub name: String,
	/// The checks, in the order they are listed.
	pub checks: Vec<Finding>,
}

impl Report {
	/// Whether no expected record is missing. A lookup error is
	/// inconclusive, not drift.
	pub fn ok(&self) -> bool {
		self.checks
			.iter()
			.all(|finding| finding.check.status != Status::Missing)
	}

	/// Whether every required record is right: `Some(false)` when one is
	/// missing or wrong, `None` when none is but one could not be checked.
	pub fn ready(&self) -> Option<bool> {
		let required = || {
			self.checks
				.iter()
				.filter(|finding| finding.required)
				.map(|finding| &finding.check.status)
		};
		if required().any(|status| *status == Status::Missing) {
			Some(false)
		} else if required().any(|status| *status == Status::LookupError) {
			None
		} else {
			Some(true)
		}
	}

	/// The group as `verify-dns --json` lists it.
	pub fn json(&self) -> Value {
		let checks: Vec<Value> = self.checks.iter().map(Finding::json).collect();
		json!({ "name": self.name, "ready": self.ready(), "checks": checks })
	}
}

/// How the JSON spells a status.
pub const fn status_name(status: &Status) -> &'static str {
	match status {
		Status::Ok => "ok",
		Status::Missing => "missing",
		Status::LookupError => "error",
		Status::Skipped => "skipped",
	}
}

/// The result `verify-dns --json` prints: `result` names the outcome, and `ok`
/// is true only when everything was verified.
pub fn report_json(reports: &[Report]) -> Value {
	let outcome = Outcome::of(
		reports
			.iter()
			.flat_map(|report| report.checks.iter().map(|finding| &finding.check)),
	);
	result_json(
		outcome,
		&reports.iter().map(Report::json).collect::<Vec<_>>(),
	)
}

/// The JSON of a check with this outcome: `result` names it, and `ok` is true
/// only when everything was verified.
pub fn result_json(outcome: Outcome, groups: &[Value]) -> Value {
	json!({ "ok": outcome == Outcome::Ok, "result": outcome.name(), "groups": groups })
}

/// Run a plan: the hostname first, when the plan has it, then each domain.
pub async fn verify(plan: &Plan, dns: &dyn DnsLookup) -> Vec<Report> {
	let mut reports = Vec::with_capacity(plan.domains.len() + 1);
	if let Some(host) = &plan.host {
		reports.push(check_host_plan(host, dns).await);
	}
	for domain in &plan.domains {
		reports.push(check_domain_plan(domain, dns).await);
	}
	reports
}

/// The `p=` value of a DKIM TXT record, whitespace removed (RFC 6376 section
/// 3.2 allows it around `=` and inside the value, and long values are split
/// across strings that some resolvers join with spaces).
pub(crate) fn public_value(record: &str) -> String {
	crate::dns::dkim_check::tag(record, "p")
		.map(|value| value.split_whitespace().collect())
		.unwrap_or_default()
}

/// The default DKIM selectors epistle publishes (the Ed25519 selector
/// plus an optional RSA selector), used to locate the `_domainkey`
/// records when a domain has no `[dkim.domain]` override. The
/// Ed25519 selector is the one the rotator currently has in service
/// when the rotation state file exists, falling back to the configured
/// selector at startup before the first tick has run. The RSA
/// selector follows the same rule through
/// [`crate::dkim::rotate::active_rsa`].
pub fn dkim_default_selectors(
	config: &Config,
) -> Result<Vec<String>, crate::dkim::rotate::RotateError> {
	let Some(dkim) = &config.dkim else {
		return Ok(Vec::new());
	};
	let mut selectors = vec![crate::dkim::rotate::active_ed25519(dkim, &config.data_dir)?.selector];
	if let Some(rsa) = crate::dkim::rotate::active_rsa(dkim, &config.data_dir)? {
		selectors.push(rsa.selector);
	}
	Ok(selectors)
}

/// One domain's DKIM selectors, ed25519 plus an optional RSA. The
/// selectors come from `[dkim.domain]` when the configuration has an
/// entry for the domain, otherwise from the default `[dkim]` block.
pub fn dkim_selectors_for(
	config: &Config,
	domain: &str,
) -> Result<Vec<String>, crate::dkim::rotate::RotateError> {
	let Some(dkim) = &config.dkim else {
		return Ok(Vec::new());
	};
	if let Some(entry) = dkim.override_for(domain) {
		return Ok(std::iter::once(entry.selector.clone())
			.chain(entry.rsa_selector.clone())
			.collect());
	}
	dkim_default_selectors(config)
}

#[cfg(test)]
mod tests;
