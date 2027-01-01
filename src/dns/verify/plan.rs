//! What a check expects, computed before any lookup from the record set
//! `epistle dns-records` prints.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::Config;
use crate::dkim::rotate::RotateError;
use crate::dns::desired::{self, Desired};
use crate::dns::listing::is_host_record;
use crate::dns::names::{canonical_name, in_domain, mx_target};
use crate::dns::provider::{RecordKind, txt_purpose};
use crate::dns::records::PublishRecord;
use crate::dns::skip::{DomainRole, SkipGroup, group_of_check};

use super::dkim_selectors_for;

/// How a published answer is compared with the expected one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rule {
	/// The mail host among the exchanges, or the null MX alone.
	Mx,
	/// One SPF record, the null SPF for a domain that sends nothing.
	Spf,
	/// One TXT record carrying the tag.
	Tagged(&'static str),
	/// One DKIM record with the public key that signs.
	Dkim,
	/// The expected value among the answers.
	Exact,
	/// A CNAME record naming the expected target.
	Cname,
}

/// One record to look up.
#[derive(Debug, Clone)]
pub(super) struct Wanted {
	pub(super) kind: String,
	pub(super) name: String,
	pub(super) record_type: RecordKind,
	pub(super) rule: Rule,
	pub(super) expected: Option<String>,
	/// The hosts the MX of the domain may name, when the record is its MX.
	pub(super) exchangers: Vec<String>,
	/// The group that keeps the record out of the published set.
	pub(super) skipped: Option<SkipGroup>,
}

/// A record of the listing, with the group that skips it.
type Row = (Option<SkipGroup>, PublishRecord);

/// What to check about the mail hostname.
#[derive(Debug, Clone)]
pub struct HostPlan {
	pub(super) hostname: String,
	pub(super) public_ipv4: Option<Ipv4Addr>,
	pub(super) public_ipv6: Option<Ipv6Addr>,
	/// The records of the host beside its addresses and reverse DNS.
	pub(super) wanted: Vec<Wanted>,
}

impl HostPlan {
	/// The plan for `hostname` and its addresses.
	pub fn of(
		config: &Config,
		hostname: &str,
		public_ipv4: Option<Ipv4Addr>,
		public_ipv6: Option<Ipv6Addr>,
	) -> Self {
		Self::from_rows(rows(config, &[]), hostname, public_ipv4, public_ipv6)
	}

	fn from_rows(
		listed: Vec<Row>,
		hostname: &str,
		public_ipv4: Option<Ipv4Addr>,
		public_ipv6: Option<Ipv6Addr>,
	) -> Self {
		let wanted = listed
			.into_iter()
			.filter(|(_, published)| published.record.kind == RecordKind::Tlsa)
			.map(other)
			.collect();
		HostPlan {
			hostname: hostname.to_string(),
			public_ipv4,
			public_ipv6,
			wanted,
		}
	}
}

/// What to check about one domain.
#[derive(Debug, Clone)]
pub struct DomainPlan {
	pub(super) name: String,
	pub(super) hostname: String,
	pub(super) role: DomainRole,
	/// The configured addresses the SPF record has to authorise.
	pub(super) public_ipv4: Option<Ipv4Addr>,
	pub(super) public_ipv6: Option<Ipv6Addr>,
	/// Whether the requester reaches the mail host.
	pub(super) reaches_host: bool,
	pub(super) wanted: Vec<Wanted>,
}

impl DomainPlan {
	/// The plan for `domain`, whose MX has to name `hostname`: the core
	/// records first, then every other record the listing holds for it.
	pub fn of(config: &Config, hostname: &str, domain: &str) -> Result<Self, RotateError> {
		Self::from_rows(
			rows(config, &[domain.to_string()]),
			config,
			hostname,
			domain,
		)
	}

	/// The plan for `domain` out of `listed`, the rows of its zone.
	fn from_rows(
		mut listed: Vec<Row>,
		config: &Config,
		hostname: &str,
		domain: &str,
	) -> Result<Self, RotateError> {
		let selectors = dkim_selectors_for(config, domain)?;
		listed.retain(|(_, published)| {
			!is_host_record(published, &config.hostname)
				&& !belongs_below(config, domain, &published.record.name)
		});
		let skip = config.skip_set();
		let mut wanted = Vec::new();
		let mut push_core = |kind: String, name: String, record_type: RecordKind, rule: Rule| {
			let purpose = match rule {
				Rule::Spf => Some("v=spf1"),
				Rule::Tagged(tag) => Some(tag),
				Rule::Dkim => Some("v=DKIM1"),
				Rule::Mx | Rule::Exact | Rule::Cname => None,
			};
			let row = take(&mut listed, &record_type, &name, purpose);
			let skipped = row
				.as_ref()
				.and_then(|(group, _)| *group)
				.or_else(|| group_of_check(&kind, &name).filter(|group| skip.skips(*group, &name)));
			// Every MX of the name belongs to the one check: any of them will do.
			let exchangers = if rule == Rule::Mx {
				row.iter()
					.cloned()
					.chain(std::iter::from_fn(|| {
						take(&mut listed, &record_type, &name, None)
					}))
					.filter_map(|(_, published)| mx_target(&published.record.value))
					.collect()
			} else {
				Vec::new()
			};
			wanted.push(Wanted {
				kind,
				name,
				record_type,
				rule,
				expected: row.map(|(_, published)| published.record.value),
				exchangers,
				skipped,
			});
		};
		push_core("MX".into(), domain.into(), RecordKind::Mx, Rule::Mx);
		push_core("SPF".into(), domain.into(), RecordKind::Txt, Rule::Spf);
		push_core(
			"DMARC".into(),
			format!("_dmarc.{domain}"),
			RecordKind::Txt,
			Rule::Tagged("v=DMARC1"),
		);
		push_core(
			"MTA-STS".into(),
			format!("_mta-sts.{domain}"),
			RecordKind::Txt,
			Rule::Tagged("v=STSv1"),
		);
		for selector in selectors {
			push_core(
				format!("DKIM {selector}"),
				format!("{selector}._domainkey.{domain}"),
				RecordKind::Txt,
				Rule::Dkim,
			);
		}
		wanted.extend(listed.into_iter().map(other));
		Ok(DomainPlan {
			name: domain.to_string(),
			hostname: hostname.to_string(),
			role: config.domain_role(domain),
			public_ipv4: config.public_ipv4,
			public_ipv6: config.public_ipv6,
			reaches_host: true,
			wanted,
		})
	}
}

/// What one request or run checks.
#[derive(Debug, Clone)]
pub struct Plan {
	pub(super) host: Option<HostPlan>,
	pub(super) domains: Vec<DomainPlan>,
}

impl Plan {
	/// The plan for the hostname (when `with_host`) and `domains`. Reads the
	/// keys and the certificate, once for all the domains, so an async caller
	/// runs it off its thread. A rotation state that cannot be read is an
	/// error of the whole plan: the selector in service is then unknown.
	pub fn of(config: &Config, domains: &[String], with_host: bool) -> Result<Self, RotateError> {
		let together = desired::for_domains(config, domains).ok().map(flatten);
		let host = with_host.then(|| {
			let listed = match &together {
				Some(all) => all.clone(),
				None => rows(config, &[]),
			};
			HostPlan::from_rows(
				listed,
				&config.hostname,
				config.public_ipv4,
				config.public_ipv6,
			)
		});
		let domains = domains
			.iter()
			.map(|domain| {
				let listed = match &together {
					Some(all) => zone_of(all, domain),
					None => rows(config, std::slice::from_ref(domain)),
				};
				DomainPlan::from_rows(listed, config, &config.hostname, domain)
			})
			.collect::<Result<_, _>>()?;
		Ok(Plan { host, domains })
	}

	/// For a requester that does not reach the mail host: stop the lookups of
	/// names outside the domains, those of an SPF record and of a CNAME target.
	pub fn for_domains_only(&mut self) {
		for domain in &mut self.domains {
			domain.reaches_host = false;
		}
	}
}

/// The rows of `all` in the zone of `domain`.
fn zone_of(all: &[Row], domain: &str) -> Vec<Row> {
	let domain = canonical_name(domain);
	all.iter()
		.filter(|(_, published)| canonical_name(&published.zone) == domain)
		.cloned()
		.collect()
}

/// The records of `domains` and of the mail host, the published ones and the
/// skipped ones. A signing key that does not load leaves the DKIM records
/// out and every other record in; their checks then say the key cannot be
/// compared.
fn rows(config: &Config, domains: &[String]) -> Vec<Row> {
	let computed = desired::for_domains(config, domains).or_else(|_| {
		let mut without_keys = config.clone();
		without_keys.dkim = None;
		desired::for_domains(&without_keys, domains)
	});
	match computed {
		Ok(computed) => flatten(computed),
		Err(errors) => {
			for error in errors {
				tracing::warn!(%error, "the DNS records cannot be computed");
			}
			Vec::new()
		}
	}
}

/// The published and the skipped records, each with the group that skips it.
fn flatten(computed: Desired) -> Vec<Row> {
	let Desired {
		records,
		warnings,
		skipped,
	} = computed;
	for warning in &warnings {
		tracing::warn!(%warning, "the DNS records are incomplete");
	}
	records
		.into_iter()
		.map(|published| (None, published))
		.chain(skipped.into_iter().flat_map(|entry| {
			let group = entry.group;
			entry
				.records
				.into_iter()
				.map(move |published| (Some(group), published))
		}))
		.collect()
}

/// Whether `name` is in a hosted domain below `domain`, which checks it.
fn belongs_below(config: &Config, domain: &str, name: &str) -> bool {
	let name = canonical_name(name);
	let domain = canonical_name(domain);
	config
		.domains
		.iter()
		.map(|hosted| canonical_name(hosted))
		.any(|hosted| hosted.len() > domain.len() && in_domain(&name, &hosted))
}

/// Take the row of `record_type` at `name` (carrying the TXT tag `purpose`,
/// when one is given) out of `rows`.
fn take(
	rows: &mut Vec<Row>,
	record_type: &RecordKind,
	name: &str,
	purpose: Option<&str>,
) -> Option<Row> {
	let name = canonical_name(name);
	let at = rows.iter().position(|(_, published)| {
		published.record.kind == *record_type
			&& canonical_name(&published.record.name) == name
			&& purpose.is_none_or(|tag| txt_purpose(&published.record.value) == Some(tag))
	})?;
	Some(rows.remove(at))
}

/// A record that is not one of the core ones.
fn other((skipped, published): Row) -> Wanted {
	let record = published.record;
	let (kind, rule) = match record.kind {
		RecordKind::Txt => txt_rule(&record.name, &record.value),
		RecordKind::Cname => ("CNAME".to_string(), Rule::Cname),
		_ => (record.kind.as_str().to_string(), Rule::Exact),
	};
	Wanted {
		kind,
		name: record.name,
		record_type: record.kind,
		rule,
		expected: Some(record.value),
		exchangers: Vec::new(),
		skipped,
	}
}

/// The label and the rule of a TXT record: the TLS-RPT record, the DMARC and
/// DKIM records of a domain alias, or a text compared as it is.
fn txt_rule(name: &str, value: &str) -> (String, Rule) {
	let name = name.to_ascii_lowercase();
	match txt_purpose(value) {
		Some(tag @ "v=TLSRPTv1") if name.starts_with("_smtp._tls.") => {
			("TLS-RPT".to_string(), Rule::Tagged(tag))
		}
		Some(tag @ "v=DMARC1") if name.starts_with("_dmarc.") => {
			("DMARC".to_string(), Rule::Tagged(tag))
		}
		Some("v=DKIM1") => match name.split_once("._domainkey.") {
			Some((selector, _)) => (format!("DKIM {selector}"), Rule::Dkim),
			None => ("TXT".to_string(), Rule::Exact),
		},
		_ => ("TXT".to_string(), Rule::Exact),
	}
}
