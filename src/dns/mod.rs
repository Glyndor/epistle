//! DNS record verification: compare the records a domain has published against
//! what epistle expects, and report drift. Read-only — it never changes DNS,
//! so it is safe to run anytime and needs no provider credentials.

pub mod authoritative;
pub mod check_host;
pub mod desired;
pub mod detect;
mod dkim_check;
pub mod handoff;
pub mod listing;
pub mod lockdown;
mod mx_check;
pub mod names;
mod outcome;
pub mod provider;
pub mod providers;
pub mod proxied_check;
pub mod publish;
pub mod reconcile;
pub mod records;
pub mod router;
pub mod rrset;
mod server;
pub mod service_records;
pub mod skip;
mod spf_check;
#[cfg(test)]
mod tests;
pub mod tlsa;
pub mod txt;
pub mod verify;
pub mod zone;
pub mod zone_lock;

use crate::dns::provider::txt_purpose;
use crate::dns::skip::DomainRole;
use crate::spf::DnsLookup;
use crate::spf::failure::{FailureClass, observed};

pub(crate) use dkim_check::{is_key_record, key_fault, key_type_fault};
pub use outcome::{Outcome, all_ok};
pub use server::Server;

/// The outcome of checking one expected record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
	/// The expected record is present.
	Ok,
	/// No matching record was found.
	Missing,
	/// The check could not be made, because a lookup failed or something it
	/// needs is not known: inconclusive, not a hard failure.
	LookupError,
	/// The record was left out on purpose: it belongs to a group the
	/// configuration skips, or it cannot be checked from here (a reverse
	/// name behind NAT). It is not missing.
	Skipped,
}

/// One checked record and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
	/// Human label for the record kind (e.g. `MX`, `SPF`, `DKIM mail`).
	pub kind: String,
	/// The DNS name queried.
	pub name: String,
	/// Outcome of the check for this record.
	pub status: Status,
	/// What was found, for the report.
	pub detail: String,
}

impl Check {
	fn ok(kind: impl Into<String>, name: impl Into<String>, detail: impl Into<String>) -> Self {
		Check {
			kind: kind.into(),
			name: name.into(),
			status: Status::Ok,
			detail: detail.into(),
		}
	}

	fn missing(
		kind: impl Into<String>,
		name: impl Into<String>,
		detail: impl Into<String>,
	) -> Self {
		Check {
			kind: kind.into(),
			name: name.into(),
			status: Status::Missing,
			detail: detail.into(),
		}
	}

	/// A lookup that failed, naming the class of the failure.
	fn failed(
		kind: impl Into<String>,
		name: impl Into<String>,
		class: Option<FailureClass>,
	) -> Self {
		let class = class.unwrap_or(FailureClass::Other).describe();
		Check {
			kind: kind.into(),
			name: name.into(),
			status: Status::LookupError,
			detail: format!("lookup failed ({class})"),
		}
	}

	/// A check that could not be made for a reason other than a failed lookup.
	fn unverified(
		kind: impl Into<String>,
		name: impl Into<String>,
		detail: impl Into<String>,
	) -> Self {
		Check {
			kind: kind.into(),
			name: name.into(),
			status: Status::LookupError,
			detail: detail.into(),
		}
	}

	fn skipped(
		kind: impl Into<String>,
		name: impl Into<String>,
		detail: impl Into<String>,
	) -> Self {
		Check {
			kind: kind.into(),
			name: name.into(),
			status: Status::Skipped,
			detail: detail.into(),
		}
	}

	/// Mark the check as one a role leaves out: a domain that sends nothing
	/// has no DKIM key in DNS, so the record is not missing.
	pub(crate) fn mark_unsent(&mut self, role: crate::dns::skip::DomainRole) {
		self.status = Status::Skipped;
		self.detail = format!("not published: the domain is {}", role.name());
	}

	/// Mark the check as belonging to a group the configuration skips: the
	/// record is not published on purpose, so it is not missing.
	pub(crate) fn mark_skipped(&mut self, group: crate::dns::skip::SkipGroup) {
		self.status = Status::Skipped;
		self.detail = format!("skipped by configuration (the {} group)", group.name());
	}
}

/// Check the core records for one domain: MX to the mail hostname, SPF, DMARC,
/// MTA-STS, and a DKIM key per selector.
pub async fn check_domain(
	domain: &str,
	hostname: &str,
	dkim_selectors: &[String],
	dns: &dyn DnsLookup,
) -> Vec<Check> {
	check_domain_for_role(domain, hostname, dkim_selectors, DomainRole::Full, dns).await
}

/// [`check_domain`] for a domain with a role. A domain that sends nothing
/// has the null SPF and no DKIM key, so its DKIM checks are skipped, not
/// missing; a domain that is switched off has the null MX instead of the
/// mail host.
pub async fn check_domain_for_role(
	domain: &str,
	hostname: &str,
	dkim_selectors: &[String],
	role: DomainRole,
	dns: &dyn DnsLookup,
) -> Vec<Check> {
	let server = Server::of(hostname);
	check_domain_for_server(domain, &server, dkim_selectors, role, dns).await
}

/// [`check_domain_for_role`] against what the configuration says of the
/// server: the exchangers the MX may name and the public addresses its mail
/// leaves from, which the SPF record has to authorise.
pub async fn check_domain_for_server(
	domain: &str,
	server: &Server<'_>,
	dkim_selectors: &[String],
	role: DomainRole,
	dns: &dyn DnsLookup,
) -> Vec<Check> {
	let mut checks = Vec::new();

	// MX: at least one exchange should be an expected one, or the null MX
	// alone for a domain that accepts no mail.
	let (answer, failure) = observed(dns.mx(domain)).await;
	checks.push(match answer {
		Ok(hosts) if role == DomainRole::Disabled => null_mx_check(domain, &hosts),
		Ok(hosts) => mx_check::expected(domain, &hosts, server),
		Err(_) => Check::failed("MX", domain, failure),
	});

	let mut spf = txt_check("SPF", domain, "v=spf1", dns).await;
	if spf.status == Status::Ok {
		if role.sends() {
			spf = spf_check::authorises(domain, spf, server, dns).await;
		} else if spf.detail.trim() != role.spf() {
			// A domain that sends nothing must say so: an SPF that still
			// names the mail host lets a message claiming the domain pass.
			spf = Check::missing(
				"SPF",
				domain,
				format!("expected {}, found {}", role.spf(), spf.detail),
			);
		}
	}
	checks.push(spf);
	checks.push(txt_check("DMARC", &format!("_dmarc.{domain}"), "v=DMARC1", dns).await);
	checks.push(txt_check("MTA-STS", &format!("_mta-sts.{domain}"), "v=STSv1", dns).await);

	for selector in dkim_selectors {
		let mut check = dkim_check::check(domain, selector, dns).await;
		if !role.sends() {
			check.mark_unsent(role);
		}
		checks.push(check);
	}

	checks
}

///
/// Two records with the same tag at the same name are a configuration mistake
/// every receiver turns into a permanent error: SPF returns `permerror` (RFC 7208 §4.5), DMARC is ignored (RFC
/// 7489 §6.6.3), MTA-STS / TLS-RPT clients treat the name as
/// unconfigured. The check flags the duplicate rather than silently
/// accepting the first match.
///
/// A single logical TXT record may arrive as several character-strings
/// (RFC 1035 §3.3.14, RFC 7489 §6.1: SPF, for instance, is one logical
/// record that some resolvers split). Join any split strings before
/// comparing, the way a verifier assembles the message header from the
/// wire. Long DKIM `p=` values (RSA) split into two strings on a typical
/// zone; the resolver currently concatenates them, so this is a guard
/// rather than the active path: if a future implementation returns the
/// strings separately, the check still produces the right answer.
///
/// Matching uses [`crate::dns::provider::txt_purpose`], so the tag is
/// recognised case-insensitively and tolerates the leading-whitespace
/// and quoted presentation forms a provider may hand back.
async fn txt_check(kind: &str, name: &str, prefix: &str, dns: &dyn DnsLookup) -> Check {
	let (answer, failure) = observed(dns.txt(name)).await;
	match answer {
		Ok(records) => {
			let matches: Vec<&String> = records
				.iter()
				.filter(|r| txt_purpose(r) == Some(prefix))
				.collect();
			single_record(kind, name, prefix, &matches)
		}
		Err(_) => Check::failed(kind, name, failure),
	}
}

/// The check of a name that must hold exactly one record of a purpose:
/// `matches` are the records of it, and `what` names it.
fn single_record(kind: &str, name: &str, what: &str, matches: &[&String]) -> Check {
	match matches {
		[record] => Check::ok(kind, name, record.as_str()),
		[] => Check::missing(kind, name, format!("no {what} record")),
		several => Check::missing(
			kind,
			name,
			format!(
				"{} {kind} records at {name}: receivers treat that as an \
				 error and every message fails; keep one",
				several.len()
			),
		),
	}
}

pub use check_host::check_host;
pub use detect::{LocalGlobals, PtrReport, detect, local_global_addresses, ptr_report};

/// The MX check: at least one exchange is the mail hostname, or the null MX
/// alone for a domain that accepts no mail.
pub(crate) fn mx_verdict(
	domain: &str,
	hostname: &str,
	role: DomainRole,
	hosts: &[String],
) -> Check {
	if role == DomainRole::Disabled {
		null_mx_check(domain, hosts)
	} else if hosts.iter().any(|h| h.eq_ignore_ascii_case(hostname)) {
		Check::ok("MX", domain, format!("→ {hostname}"))
	} else if hosts.is_empty() {
		Check::missing("MX", domain, "no MX records")
	} else {
		Check::missing(
			"MX",
			domain,
			format!("MX present but not {hostname}: {}", hosts.join(", ")),
		)
	}
}

/// A domain that sends nothing must say so: an SPF that still names the mail
/// host lets a message claiming the domain pass.
pub(crate) fn spf_for_role(spf: Check, domain: &str, role: DomainRole) -> Check {
	if !role.sends() && spf.status == Status::Ok && spf.detail.trim() != role.spf() {
		return Check::missing(
			"SPF",
			domain,
			format!("expected {}, found {}", role.spf(), spf.detail),
		);
	}
	spf
}

/// The MX check of a domain that accepts no mail: the null MX (RFC 7505)
/// and nothing else. The resolver trims the trailing dot, so the root name
/// arrives as an empty string.
fn null_mx_check(domain: &str, hosts: &[String]) -> Check {
	let is_null = |host: &String| host.is_empty() || host == ".";
	if !hosts.is_empty() && hosts.iter().all(is_null) {
		Check::ok("MX", domain, "null MX (accepts no mail)")
	} else if hosts.is_empty() {
		Check::missing("MX", domain, "no MX records, expected the null MX")
	} else {
		Check::missing(
			"MX",
			domain,
			format!("expected the null MX, found: {}", hosts.join(", ")),
		)
	}
}

/// Whether one of the TXT `records` of `name` carries the tag `prefix`.
///
/// Two records with the same tag at the same name are a configuration mistake
/// every receiver turns into a permanent error: SPF returns `permerror` (RFC 7208 §4.5), DMARC is ignored (RFC
/// 7489 §6.6.3), MTA-STS / TLS-RPT clients treat the name as
/// unconfigured. The check flags the duplicate rather than silently
/// accepting the first match.
///
/// A single logical TXT record may arrive as several character-strings
/// (RFC 1035 §3.3.14, RFC 7489 §6.1: SPF, for instance, is one logical
/// record that some resolvers split). Join any split strings before
/// comparing, the way a verifier assembles the message header from the
/// wire. Long DKIM `p=` values (RSA) split into two strings on a typical
/// zone; the resolver currently concatenates them, so this is a guard
/// rather than the active path: if a future implementation returns the
/// strings separately, the check still produces the right answer.
///
/// Matching uses [`crate::dns::provider::txt_purpose`], so the tag is
/// recognised case-insensitively and tolerates the leading-whitespace
/// and quoted presentation forms a provider may hand back.
pub(crate) fn txt_verdict(kind: &str, name: &str, prefix: &str, records: &[String]) -> Check {
	let mut matches = records.iter().filter(|r| txt_purpose(r) == Some(prefix));
	let first = matches.next();
	match (first, matches.next()) {
		(Some(record), None) => Check::ok(kind, name, record.clone()),
		(Some(_), Some(_)) => {
			// Count again from the front so the message names the
			// actual number, not "more than one". The first iterator
			// includes nulls.
			let count = records
				.iter()
				.filter(|r| txt_purpose(r) == Some(prefix))
				.count();
			Check::missing(
				kind,
				name,
				format!(
					"{count} {kind} records at {name}: receivers treat that as an \
					 error and every message fails; keep one"
				),
			)
		}
		(None, _) => Check::missing(kind, name, format!("no {prefix} record")),
	}
}
