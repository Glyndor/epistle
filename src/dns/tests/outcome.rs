//! The three outcomes of a check: what is verified, what is drift and what
//! could not be checked.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;

use super::*;
use crate::spf::DnsFailure;
use crate::spf::failure::note;

const HOST: &str = "mail.example.org";
const DKIM: &str = "sel._domainkey.example.org";

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

#[derive(Default)]
struct Zone {
	txt: HashMap<String, Vec<String>>,
	mx: Vec<String>,
	addresses: Vec<IpAddr>,
	/// Names that answer these addresses instead of `addresses`.
	addresses_of: HashMap<String, Vec<IpAddr>>,
	/// Every lookup fails this way.
	down: Option<FailureClass>,
	/// TXT lookups of this name fail.
	broken: Option<String>,
	/// Address lookups alone fail this way.
	addresses_down: Option<FailureClass>,
}

impl Zone {
	fn txt_at(mut self, name: &str, value: &str) -> Self {
		self.txt.insert(name.to_string(), vec![value.to_string()]);
		self
	}

	fn answer<T: Send + 'static>(&self, value: T, broken: bool) -> Answer<'_, T> {
		let down = self.down.or(broken.then_some(FailureClass::Other));
		Box::pin(async move {
			match down {
				Some(class) => {
					note(class);
					Err(DnsFailure::Temporary)
				}
				None => Ok(value),
			}
		})
	}
}

impl DnsLookup for Zone {
	fn txt(&self, name: &str) -> Answer<'_, Vec<String>> {
		let found = self.txt.get(name).cloned().unwrap_or_default();
		self.answer(found, self.broken.as_deref() == Some(name))
	}
	fn addresses(&self, name: &str) -> Answer<'_, Vec<IpAddr>> {
		if let Some(class) = self.addresses_down {
			return Box::pin(async move {
				note(class);
				Err(DnsFailure::Temporary)
			});
		}
		let found = self.addresses_of.get(name).unwrap_or(&self.addresses);
		self.answer(found.clone(), false)
	}
	fn mx(&self, _name: &str) -> Answer<'_, Vec<String>> {
		self.answer(self.mx.clone(), false)
	}
	fn ptr(&self, _ip: IpAddr) -> Answer<'_, Vec<String>> {
		self.answer(Vec::new(), false)
	}
}

fn find<'a>(checks: &'a [Check], kind: &str) -> &'a Check {
	checks
		.iter()
		.find(|check| check.kind == kind)
		.unwrap_or_else(|| panic!("no {kind} check in {checks:?}"))
}

fn sending_from(address: &str) -> Server<'static> {
	Server {
		public_ipv4: Some(address.parse().expect("address")),
		..Server::of(HOST)
	}
}

async fn domain(server: &Server<'_>, zone: &Zone) -> Vec<Check> {
	check_domain_for_server(
		"example.org",
		server,
		&["sel".to_string()],
		DomainRole::Full,
		zone,
	)
	.await
}

#[tokio::test]
async fn every_lookup_failing_is_unknown() {
	let zone = Zone {
		down: Some(FailureClass::Timeout),
		..Zone::default()
	};
	let mut checks = check_host(HOST, None, None, &zone).await;
	checks.extend(domain(&Server::of(HOST), &zone).await);
	assert_eq!(Outcome::of(&checks), Outcome::Unknown, "{checks:?}");
	assert!(!all_ok(&checks));
}

#[tokio::test]
async fn the_detail_names_the_class_of_the_failure() {
	for (class, words) in [
		(FailureClass::Timeout, "timeout"),
		(FailureClass::ServerFailure, "server failure"),
		(FailureClass::Refused, "refused"),
		(FailureClass::Bogus, "DNSSEC bogus"),
	] {
		let zone = Zone {
			down: Some(class),
			..Zone::default()
		};
		let checks = domain(&Server::of(HOST), &zone).await;
		let expected = format!("lookup failed ({words})");
		assert!(
			checks.iter().all(|check| check.detail == expected),
			"{checks:?}"
		);
		let host = check_host(HOST, None, None, &zone).await;
		assert_eq!(host[0].detail, expected);
	}
}

#[test]
fn drift_wins_over_unknown() {
	assert_eq!(Outcome::Unknown.and(Outcome::Drift), Outcome::Drift);
	assert_eq!(Outcome::Ok.and(Outcome::Unknown), Outcome::Unknown);
	assert_eq!(Outcome::Ok.and(Outcome::Ok), Outcome::Ok);
}

#[tokio::test]
async fn a_resolved_private_address_is_not_checked_for_a_reverse_name() {
	let zone = Zone {
		addresses: vec![
			"192.168.1.5".parse().expect("v4"),
			"fd00::5".parse().expect("v6"),
		],
		..Zone::default()
	};
	let checks = check_host(HOST, None, None, &zone).await;
	for (kind, key) in [
		("PTR 192.168.1.5", "public_ipv4"),
		("PTR fd00::5", "public_ipv6"),
	] {
		let check = find(&checks, kind);
		assert_eq!(check.status, Status::Skipped, "{checks:?}");
		assert_eq!(
			check.detail,
			format!("set `{key}` to check the reverse name from behind NAT")
		);
	}
	assert_eq!(Outcome::of(&checks), Outcome::Ok);
}

#[tokio::test]
async fn an_spf_that_passes_through_two_includes_is_ok() {
	let zone = Zone::default()
		.txt_at("example.org", "v=spf1 include:one.example -all")
		.txt_at("one.example", "v=spf1 include:two.example -all")
		.txt_at("two.example", "v=spf1 ip4:203.0.113.10 -all");
	let checks = domain(&sending_from("203.0.113.10"), &zone).await;
	assert_eq!(find(&checks, "SPF").status, Status::Ok, "{checks:?}");
}

#[tokio::test]
async fn an_spf_that_does_not_cover_the_server_is_missing() {
	let zone = Zone::default().txt_at("example.org", "v=spf1 ip4:198.51.100.7 -all");
	let checks = domain(&sending_from("203.0.113.10"), &zone).await;
	let spf = find(&checks, "SPF");
	assert_eq!(spf.status, Status::Missing, "{checks:?}");
	assert!(spf.detail.starts_with("fail for 203.0.113.10"), "{spf:?}");
}

#[tokio::test]
async fn an_spf_that_cannot_be_followed_is_an_error() {
	let zone = Zone {
		broken: Some("one.example".to_string()),
		..Zone::default()
	}
	.txt_at("example.org", "v=spf1 include:one.example -all");
	let checks = domain(&sending_from("203.0.113.10"), &zone).await;
	assert_eq!(
		find(&checks, "SPF").status,
		Status::LookupError,
		"{checks:?}"
	);
}

/// A server that sends from one address of each family.
fn dual_stack() -> Server<'static> {
	Server {
		public_ipv6: Some("2001:db8::10".parse().expect("address")),
		..sending_from("203.0.113.10")
	}
}

#[tokio::test]
async fn an_spf_that_covers_one_family_only_is_missing_for_the_other() {
	let zone = Zone::default().txt_at("example.org", "v=spf1 ip4:203.0.113.10 -all");
	let checks = domain(&dual_stack(), &zone).await;
	let spf = find(&checks, "SPF");
	assert_eq!(spf.status, Status::Missing, "{checks:?}");
	assert!(spf.detail.starts_with("fail for 2001:db8::10:"), "{spf:?}");
}

#[tokio::test]
async fn an_spf_published_inside_quotes_is_evaluated() {
	let zone = Zone::default().txt_at("example.org", "\"v=spf1 ip4:203.0.113.10 -all\"");
	let checks = domain(&sending_from("203.0.113.10"), &zone).await;
	assert_eq!(find(&checks, "SPF").status, Status::Ok, "{checks:?}");
}

#[tokio::test]
async fn an_spf_whose_server_address_lookup_times_out_is_an_error() {
	let zone = Zone {
		addresses_down: Some(FailureClass::Timeout),
		..Zone::default()
	}
	.txt_at("example.org", "v=spf1 ip4:203.0.113.10 -all");
	let checks = domain(&Server::of(HOST), &zone).await;
	let spf = find(&checks, "SPF");
	assert_eq!(spf.status, Status::LookupError, "{checks:?}");
	assert_eq!(spf.detail, "lookup failed (timeout)");
}

#[tokio::test]
async fn a_pass_for_one_address_does_not_hide_a_lookup_failure_for_another() {
	let zone = Zone {
		broken: Some("one.example".to_string()),
		..Zone::default()
	}
	.txt_at(
		"example.org",
		"v=spf1 ip4:203.0.113.10 include:one.example -all",
	);
	let checks = domain(&dual_stack(), &zone).await;
	assert_eq!(
		find(&checks, "SPF").status,
		Status::LookupError,
		"{checks:?}"
	);
}

#[tokio::test]
async fn a_key_record_without_the_version_tag_is_a_key() {
	let zone = Zone::default().txt_at(DKIM, "k=ed25519; p=AAAA");
	let checks = domain(&Server::of(HOST), &zone).await;
	assert_eq!(find(&checks, "DKIM sel").status, Status::Ok, "{checks:?}");
}

#[tokio::test]
async fn a_revoked_key_is_not_published() {
	for record in ["v=DKIM1; k=ed25519; p=", "k=ed25519; p="] {
		let zone = Zone::default().txt_at(DKIM, record);
		let checks = domain(&Server::of(HOST), &zone).await;
		let dkim = find(&checks, "DKIM sel");
		assert_eq!(dkim.status, Status::Missing, "{record}: {checks:?}");
		assert!(dkim.detail.contains("revoked"), "{dkim:?}");
	}
}

#[tokio::test]
async fn the_mx_of_a_gateway_is_expected_when_it_is_listed() {
	let gateway = vec!["gw.example.net".to_string()];
	let server = Server {
		exchangers: &gateway,
		..Server::of(HOST)
	};
	let mut zone = Zone {
		mx: gateway.clone(),
		..Zone::default()
	};
	let checks = domain(&server, &zone).await;
	assert_eq!(find(&checks, "MX").status, Status::Ok, "{checks:?}");
	zone.mx = vec![HOST.to_string()];
	let checks = domain(&server, &zone).await;
	let mx = find(&checks, "MX");
	assert_eq!(mx.status, Status::Missing, "{checks:?}");
	assert!(mx.detail.contains("gw.example.net"), "{mx:?}");
}

#[tokio::test]
async fn an_spf_with_no_public_address_to_evaluate_is_unknown() {
	let zone = Zone {
		addresses: vec!["192.168.1.10".parse().expect("v4")],
		..Zone::default()
	}
	.txt_at("example.org", "v=spf1 ip4:203.0.113.9 -all");
	let checks = domain(&Server::of(HOST), &zone).await;
	let spf = find(&checks, "SPF");
	assert_eq!(spf.status, Status::LookupError, "{checks:?}");
	assert!(spf.detail.contains("public_ipv4"), "{spf:?}");
}

#[tokio::test]
async fn the_records_wanted_behind_a_gateway_verify() {
	let config: crate::config::Config = toml::from_str(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n\
		 [mx_expected]\n'example.org' = ['gw.example.net']\n",
	)
	.expect("config");
	let mut zone = Zone {
		mx: vec!["gw.example.net".to_string()],
		..Zone::default()
	};
	zone.addresses_of.insert(
		HOST.to_string(),
		vec!["198.51.100.7".parse().expect("server")],
	);
	zone.addresses_of.insert(
		"gw.example.net".to_string(),
		vec!["203.0.113.50".parse().expect("gateway")],
	);
	for wanted in crate::dns::desired::from_config(&config)
		.expect("records")
		.records
	{
		let record = wanted.record;
		if record.kind == crate::dns::provider::RecordKind::Txt {
			zone.txt.entry(record.name).or_default().push(record.value);
		}
	}
	let server = Server::configured(&config, HOST, "example.org");
	let checks =
		check_domain_for_server("example.org", &server, &[], DomainRole::Full, &zone).await;
	assert_eq!(Outcome::of(&checks), Outcome::Ok, "{checks:?}");
}
