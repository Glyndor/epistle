//! The exit code and the `result` of `verify-dns`.

use super::base::FakeDns;
use crate::cli::verify::dns::tests::*;
use crate::spf::DnsFailure;
use std::net::IpAddr;
use std::pin::Pin;

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// A resolver that answers nothing.
struct Down;

impl DnsLookup for Down {
	fn txt(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	fn addresses(&self, _name: &str) -> Answer<'_, Vec<IpAddr>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	fn mx(&self, _name: &str) -> Answer<'_, Vec<String>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	fn ptr(&self, _ip: IpAddr) -> Answer<'_, Vec<String>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
}

async fn verify(extra: &str, dns: &dyn DnsLookup) -> (ExitCode, serde_json::Value) {
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n{extra}"
	))
	.expect("config");
	let mut out = Vec::new();
	let code = report(
		&config.domains,
		&config.hostname,
		config.public_ipv4,
		config.public_ipv6,
		dns,
		&config,
		(true, &mut out),
		crate::cli::style::Progress::start("checking"),
	)
	.await;
	(code, serde_json::from_slice(&out).expect("JSON"))
}

#[tokio::test]
async fn a_run_that_could_check_nothing_is_unknown() {
	let (code, result) = verify("", &Down).await;
	assert_eq!(code, ExitCode::from(3), "{result}");
	assert_eq!(result["result"], "unknown");
	assert_eq!(result["ok"], false);
}

#[tokio::test]
async fn a_run_with_a_missing_record_is_drift() {
	let (code, result) = verify("", &FakeDns::default()).await;
	assert_eq!(code, ExitCode::FAILURE, "{result}");
	assert_eq!(result["result"], "drift");
	assert_eq!(result["ok"], false);
}

#[tokio::test]
async fn the_configured_exchangers_are_the_expected_mx() {
	let mut dns = FakeDns::default();
	dns.mx
		.insert("example.org".into(), vec!["gw.example.net".into()]);
	let (_, result) = verify("[mx_expected]\n'example.org' = ['gw.example.net']\n", &dns).await;
	let mx = result["groups"][1]["checks"]
		.as_array()
		.expect("checks")
		.iter()
		.find(|check| check["kind"] == "MX")
		.expect("an MX check");
	assert_eq!(mx["status"], "ok", "{result}");
}
