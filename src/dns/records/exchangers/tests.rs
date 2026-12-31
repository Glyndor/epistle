//! The MX records of a domain behind an inbound gateway.

use crate::config::Config;
use crate::dns::desired;
use crate::dns::provider::RecordKind;

fn exchangers(extra: &str, domain: &str) -> Vec<String> {
	values(extra, domain, RecordKind::Mx)
}

fn values(extra: &str, domain: &str, kind: RecordKind) -> Vec<String> {
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\n\
		 domains = ['example.org', 'example.net']\n{extra}"
	))
	.expect("config");
	desired::from_config(&config)
		.expect("records")
		.records
		.into_iter()
		.filter(|entry| entry.record.kind == kind && entry.record.name == domain)
		.map(|entry| entry.record.value)
		.collect()
}

const GATEWAY: &str = "[mx_expected]\n'Example.org' = ['gw.example.net.', 'gw2.example.net']\n";

#[test]
fn a_domain_with_expected_exchangers_publishes_them() {
	assert_eq!(
		exchangers(GATEWAY, "example.org"),
		["10 gw.example.net", "10 gw2.example.net"]
	);
}

#[test]
fn a_domain_without_an_entry_publishes_the_hostname() {
	assert_eq!(exchangers(GATEWAY, "example.net"), ["10 mail.example.org"]);
}

#[test]
fn a_switched_off_domain_keeps_the_null_mx() {
	let extra = format!("disabled_domains = ['example.org']\n{GATEWAY}");
	assert_eq!(exchangers(&extra, "example.org"), ["0 ."]);
}

#[test]
fn the_spf_of_a_domain_behind_a_gateway_names_the_server() {
	let spf = |domain| {
		values(GATEWAY, domain, RecordKind::Txt)
			.into_iter()
			.filter(|value| value.starts_with("v=spf1"))
			.collect::<Vec<_>>()
	};
	assert_eq!(spf("example.org"), ["v=spf1 a:mail.example.org mx -all"]);
	assert_eq!(spf("example.net"), ["v=spf1 mx -all"]);
}
