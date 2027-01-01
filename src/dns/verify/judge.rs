//! Ask the resolver what a plan names and judge each answer.

use std::net::IpAddr;

use crate::dns::check_host::read_host;
use crate::dns::mx_check;
use crate::dns::names::{canonical_name, mx_target};
use crate::dns::provider::{RecordKind, parse_srv};
use crate::dns::skip::DomainRole;
use crate::dns::spf_check;
use crate::dns::txt::{same_txt_value, txt_logical};
use crate::dns::{
	Check, Server, Status, is_key_record, key_fault, key_type_fault, mx_verdict, single_record,
	spf_for_role, txt_verdict,
};
use crate::spf::failure::observed;
use crate::spf::{DnsFailure, DnsLookup, SrvRecord};

use super::concurrent::{Pending, bounded};
use super::plan::{Rule, Wanted};
use super::{DomainPlan, Finding, HostPlan, Report, public_value};

/// Lookups of one domain that run at once.
const LOOKUPS_AT_ONCE: usize = 8;

/// The checks of one domain.
pub async fn check_domain_plan<'a>(plan: &'a DomainPlan, dns: &'a dyn DnsLookup) -> Report {
	let mut lookups: Vec<Pending<'a, Finding>> = Vec::with_capacity(plan.wanted.len());
	let server = Server {
		public_ipv4: plan.public_ipv4,
		public_ipv6: plan.public_ipv6,
		..Server::of(&plan.hostname)
	};
	for wanted in &plan.wanted {
		lookups.push(Box::pin(judge(
			wanted,
			server,
			plan.role,
			plan.reaches_host,
			dns,
		)));
	}
	Report {
		name: plan.name.clone(),
		checks: bounded(lookups, LOOKUPS_AT_ONCE).await,
	}
}

/// The checks of the mail hostname: its addresses, their reverse DNS and its
/// TLSA record.
pub async fn check_host_plan(plan: &HostPlan, dns: &dyn DnsLookup) -> Report {
	let hostname = plan.hostname.as_str();
	let read = read_host(hostname, plan.public_ipv4, plan.public_ipv6, dns).await;
	let mut findings = Vec::new();
	for check in read.address {
		findings.extend(address_findings(check, plan, read.resolved.as_deref()));
	}
	for (check, names) in read.ptr {
		findings.push(Finding::new(
			check,
			"PTR",
			Some(plan.hostname.clone()),
			names,
		));
	}
	for wanted in &plan.wanted {
		let server = Server::of(hostname);
		findings.push(judge(wanted, server, DomainRole::Full, true, dns).await);
	}
	Report {
		name: plan.hostname.clone(),
		checks: findings,
	}
}

/// An address check of the hostname with its expected value and the answers
/// of its family. Without configured addresses one `A/AAAA` check covers both
/// families, and each family that has addresses gets a finding of its own
/// record type; when neither has any, both are listed.
fn address_findings(check: Check, plan: &HostPlan, resolved: Option<&[IpAddr]>) -> Vec<Finding> {
	let listed = |wanted: fn(&IpAddr) -> bool| -> Option<Vec<String>> {
		resolved.map(|addresses| {
			addresses
				.iter()
				.filter(|ip| wanted(ip))
				.map(ToString::to_string)
				.collect()
		})
	};
	match check.kind.as_str() {
		"A" => vec![Finding::new(
			check,
			"A",
			plan.public_ipv4.map(|ip| ip.to_string()),
			listed(IpAddr::is_ipv4),
		)],
		"AAAA" => vec![Finding::new(
			check,
			"AAAA",
			plan.public_ipv6.map(|ip| ip.to_string()),
			listed(IpAddr::is_ipv6),
		)],
		_ => {
			let families = [
				("A", listed(IpAddr::is_ipv4)),
				("AAAA", listed(IpAddr::is_ipv6)),
			];
			let has_addresses =
				|found: &Option<Vec<String>>| found.as_ref().is_some_and(|list| !list.is_empty());
			let any = families.iter().any(|(_, found)| has_addresses(found));
			families
				.into_iter()
				.filter(|(_, found)| !any || has_addresses(found))
				.map(|(record_type, found)| {
					let mut check = check.clone();
					if let Some(list) = found.as_ref().filter(|list| !list.is_empty()) {
						check.detail = format!("resolved: {}", list.join(", "));
					}
					Finding::new(check, record_type, None, found)
				})
				.collect()
		}
	}
}

/// Look one record up and judge the answer. A skipped record, and the DKIM
/// key of a domain that sends nothing, are not looked up.
async fn judge(
	wanted: &Wanted,
	server: Server<'_>,
	role: DomainRole,
	reaches_host: bool,
	dns: &dyn DnsLookup,
) -> Finding {
	let unsent = wanted.rule == Rule::Dkim && !role.sends();
	let mut found = None;
	let check = if unsent || wanted.skipped.is_some() {
		let mut check = Check::missing(&wanted.kind, &wanted.name, "");
		if unsent {
			check.mark_unsent(role);
		}
		if let Some(group) = wanted.skipped {
			check.mark_skipped(group);
		}
		check
	} else if wanted.rule == Rule::Cname {
		let (check, answers) = cname_check(wanted, reaches_host, dns).await;
		found = answers;
		check
	} else {
		match observed(lookup(wanted, dns)).await {
			(Ok(answers), _) => {
				let check = verdict(wanted, server, role, reaches_host, &answers, dns).await;
				found = Some(answers);
				check
			}
			(Err(_), failure) => Check::failed(&wanted.kind, &wanted.name, failure),
		}
	};
	Finding::new(
		check,
		wanted.record_type.as_str(),
		wanted.expected.clone(),
		found,
	)
}

/// The answers for one record, each in presentation form.
async fn lookup(wanted: &Wanted, dns: &dyn DnsLookup) -> Result<Vec<String>, DnsFailure> {
	match &wanted.record_type {
		RecordKind::Mx => dns.mx(&wanted.name).await,
		RecordKind::Txt => dns.txt(&wanted.name).await,
		RecordKind::Srv => Ok(dns.srv(&wanted.name).await?.iter().map(srv_value).collect()),
		other => dns.values(&wanted.name, other).await,
	}
}

/// A CNAME record must name the expected target. Without one, an address at
/// the name is accepted when it is an address of the target. The answers are
/// the CNAME values, or none when the name has no CNAME.
async fn cname_check(
	wanted: &Wanted,
	reaches_host: bool,
	dns: &dyn DnsLookup,
) -> (Check, Option<Vec<String>>) {
	let (kind, name) = (wanted.kind.as_str(), wanted.name.as_str());
	let expected = wanted.expected.as_deref().unwrap_or_default();
	let (answers, failure) = observed(dns.values(name, &RecordKind::Cname)).await;
	let answers = match answers {
		Ok(answers) => answers,
		Err(_) => return (Check::failed(kind, name, failure), None),
	};
	if !answers.is_empty() {
		let check = if answers
			.iter()
			.any(|answer| same_value(&RecordKind::Cname, expected, answer))
		{
			Check::ok(kind, name, format!("→ {expected}"))
		} else {
			Check::missing(
				kind,
				name,
				format!(
					"the CNAME record at {name} points to {}, not {expected}",
					answers.join(", ")
				),
			)
		};
		return (check, Some(answers));
	}
	let (own, failure) = observed(dns.addresses(name)).await;
	let own = match own {
		Ok(addresses) => addresses,
		Err(_) => return (Check::failed(kind, name, failure), None),
	};
	if own.is_empty() {
		let check = Check::missing(kind, name, format!("no CNAME record at {name}"));
		return (check, Some(Vec::new()));
	}
	// The target is often the mail host.
	if !reaches_host {
		let detail = format!("an address at {name}, not a CNAME; not compared for this key");
		return (Check::unverified(kind, name, detail), Some(Vec::new()));
	}
	let target = canonical_name(expected);
	let (targets, failure) = observed(dns.addresses(&target)).await;
	let targets = match targets {
		Ok(addresses) => addresses,
		Err(_) => return (Check::failed(kind, name, failure), None),
	};
	let check = if !targets.is_empty() && own.iter().all(|ip| targets.contains(ip)) {
		Check::ok(
			kind,
			name,
			format!("→ {expected} (an address at {name}, not a CNAME)"),
		)
	} else {
		Check::missing(
			kind,
			name,
			format!("no CNAME record at {name}, and its address is not one of {expected}"),
		)
	};
	(check, Some(Vec::new()))
}

fn srv_value(record: &SrvRecord) -> String {
	let dot = if record.target == "." { "" } else { "." };
	format!(
		"{} {} {} {}{dot}",
		record.priority, record.weight, record.port, record.target
	)
}

async fn verdict(
	wanted: &Wanted,
	server: Server<'_>,
	role: DomainRole,
	reaches_host: bool,
	found: &[String],
	dns: &dyn DnsLookup,
) -> Check {
	let (kind, name) = (wanted.kind.as_str(), wanted.name.as_str());
	match wanted.rule {
		// A domain that accepts mail names any of its exchangers: the hostname,
		// or one of those `mx_expected` lists for it.
		Rule::Mx if role != DomainRole::Disabled && !wanted.exchangers.is_empty() => {
			let server = Server {
				exchangers: &wanted.exchangers,
				..server
			};
			mx_check::expected(name, found, &server)
		}
		Rule::Mx => mx_verdict(name, server.hostname, role, found),
		// A sending domain has its record evaluated for each address of the
		// server, as `status` does. The evaluation asks for whatever names the
		// record holds, so a requester that does not reach the mail host is
		// only told that the record is there.
		Rule::Spf => {
			let spf = txt_verdict(kind, name, "v=spf1", found);
			if !role.sends() || spf.status != Status::Ok {
				spf_for_role(spf, name, role)
			} else if reaches_host {
				spf_check::authorises(name, spf, &server, dns).await
			} else {
				let detail = format!("published, not evaluated for this key: {}", spf.detail);
				Check::unverified(kind, name, detail)
			}
		}
		Rule::Tagged(tag) => txt_verdict(kind, name, tag, found),
		Rule::Dkim => dkim_verdict(wanted, found),
		// A CNAME is looked up by `cname_check`, which also reads the addresses
		// that can stand in for it; this arm only compares the values given.
		Rule::Exact | Rule::Cname => exact_verdict(wanted, found),
	}
}

/// One DKIM record, whose `p=` is the public key that signs.
fn dkim_verdict(wanted: &Wanted, found: &[String]) -> Check {
	let keys: Vec<&String> = found.iter().filter(|r| is_key_record(r)).collect();
	let check = single_record(&wanted.kind, &wanted.name, "v=DKIM1", &keys);
	// A record with no usable `p=` is wrong whatever the signing key is.
	if check.status == Status::Ok
		&& let Some(fault) = keys.first().and_then(|key| key_fault(key))
	{
		return Check::missing(&wanted.kind, &wanted.name, fault);
	}
	let Some(expected) = &wanted.expected else {
		// The key that says whether the p= is right cannot be read from here,
		// so the check is unknown whether the record is published or not: a
		// missing record is not told to the operator as drift, since the value
		// to publish is not known. Several copies are wrong whatever the key.
		// This is decided: "missing" would ask for a change nobody can spell
		// out until the server reads its own key.
		if check.status == Status::Missing && keys.len() > 1 {
			return check;
		}
		return Check::unverified(
			&wanted.kind,
			&wanted.name,
			format!(
				"{} (the published p= could not be compared: the signing key cannot be read)",
				check.detail
			),
		);
	};
	if check.status != Status::Ok {
		return check;
	}
	// A record split in several strings compares as the one text it is.
	let published = txt_logical(&check.detail);
	if public_value(expected) != public_value(&published) {
		return Check::missing(
			&wanted.kind,
			&wanted.name,
			"published p= does not match the signing key; update the TXT record",
		);
	}
	match key_type_fault(&published, expected) {
		Some(fault) => Check::missing(&wanted.kind, &wanted.name, fault),
		None => check,
	}
}

fn exact_verdict(wanted: &Wanted, found: &[String]) -> Check {
	let (kind, name) = (wanted.kind.as_str(), wanted.name.as_str());
	let record_type = wanted.record_type.as_str();
	let expected = wanted.expected.as_deref().unwrap_or_default();
	if found
		.iter()
		.any(|value| same_value(&wanted.record_type, expected, value))
	{
		Check::ok(kind, name, expected)
	} else if found.is_empty() {
		Check::missing(kind, name, format!("no {record_type} record at {name}"))
	} else {
		Check::missing(
			kind,
			name,
			format!("the {record_type} record at {name} is not the expected one"),
		)
	}
}

/// Whether an answer says what the expected value says.
fn same_value(record_type: &RecordKind, expected: &str, found: &str) -> bool {
	let folded = |value: &str| {
		value
			.split_whitespace()
			.collect::<Vec<_>>()
			.join(" ")
			.to_ascii_lowercase()
	};
	match record_type {
		RecordKind::Txt => same_txt_value(expected, found),
		RecordKind::Mx => mx_target(expected) == Some(canonical_name(found)),
		RecordKind::Cname => canonical_name(expected) == canonical_name(found),
		RecordKind::Srv => parse_srv(&folded(expected)) == parse_srv(&folded(found)),
		_ => folded(expected) == folded(found),
	}
}
