//! Per-domain DKIM selectors in `verify-dns`: a domain with a
//! `[dkim.domain]` override is checked against its own selector only.

use crate::cli::verify::dns::tests::*;
use crate::config::Config;
use crate::spf::DnsFailure;
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;

#[derive(Default)]
struct StubDns {
	txt: HashMap<String, Vec<String>>,
	mx: HashMap<String, Vec<String>>,
	addresses: HashMap<String, Vec<IpAddr>>,
	ptr: HashMap<IpAddr, Vec<String>>,
	cname: HashMap<String, Vec<String>>,
}

impl DnsLookup for StubDns {
	fn txt(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let v = self.txt.get(name).cloned().unwrap_or_default();
		Box::pin(async move { Ok(v) })
	}
	fn addresses(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsFailure>> + Send + '_>> {
		let v = self.addresses.get(name).cloned().unwrap_or_default();
		Box::pin(async move { Ok(v) })
	}
	fn mx(
		&self,
		name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let v = self.mx.get(name).cloned().unwrap_or_default();
		Box::pin(async move { Ok(v) })
	}
	fn ptr(
		&self,
		ip: IpAddr,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		let v = self.ptr.get(&ip).cloned().unwrap_or_default();
		Box::pin(async move { Ok(v) })
	}
	fn values(
		&self,
		name: &str,
		kind: &crate::dns::provider::RecordKind,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		// Only the CNAMEs the fixture publishes are answered; a name without
		// one gets no records, which is what a healthy zone returns.
		let answer = matches!(kind, crate::dns::provider::RecordKind::Cname);
		let v = if answer {
			self.cname.get(name).cloned().unwrap_or_default()
		} else {
			return Box::pin(async { Err(DnsFailure::Temporary) });
		};
		Box::pin(async move { Ok(v) })
	}
}

fn config_with_override(
	dir: &std::path::Path,
	default_sel: &str,
	override_domain: &str,
	override_sel: &str,
) -> Config {
	let toml = format!(
		r#"
hostname = "mail.example.org"
data_dir = {dir:?}
domains = ["example.org", "example.net"]

[dkim]
selector = "{default_sel}"
key_file = {:?}

[[dkim.domain]]
name = "{override_domain}"
selector = "{override_sel}"
key_file = {:?}
"#,
		dir.join("default.pem"),
		dir.join("override.pem"),
	);
	toml::from_str(&toml).expect("config")
}

#[tokio::test]
async fn per_domain_override_uses_its_own_selector() {
	// Real ed25519 keys: the expected p= of each selector is the public key
	// of the key file that selector signs with.
	let dir = tempfile::tempdir().expect("tempdir");
	let (default_pem, default_record) = crate::dkim::generate_key().expect("key");
	let (override_pem, override_record) = crate::dkim::generate_key().expect("key");
	std::fs::write(dir.path().join("default.pem"), default_pem).expect("write key");
	std::fs::write(dir.path().join("override.pem"), override_pem).expect("write key");
	let mut dns = StubDns::default();
	// The hostname and every domain have published records; only the
	// DKIM selectors differ per domain to exercise the override.
	dns.addresses.insert(
		"mail.example.org".into(),
		vec!["203.0.113.10".parse().unwrap()],
	);
	dns.ptr.insert(
		"203.0.113.10".parse().unwrap(),
		vec!["mail.example.org".into()],
	);
	dns.txt.insert(
		"per-sel._domainkey.example.org".into(),
		vec![override_record.clone()],
	);
	dns.txt.insert(
		"default-sel._domainkey.example.net".into(),
		vec![default_record.clone()],
	);
	dns.txt
		.insert("example.org".into(), vec!["v=spf1 mx -all".into()]);
	dns.txt
		.insert("example.net".into(), vec!["v=spf1 mx -all".into()]);
	dns.txt
		.insert("_dmarc.example.org".into(), vec!["v=DMARC1; p=none".into()]);
	dns.txt
		.insert("_mta-sts.example.org".into(), vec!["v=STSv1; id=x".into()]);
	dns.txt.insert(
		"_smtp._tls.example.org".into(),
		vec!["v=TLSRPTv1; rua=mailto:postmaster@example.org".into()],
	);
	dns.txt
		.insert("_dmarc.example.net".into(), vec!["v=DMARC1; p=none".into()]);
	dns.txt
		.insert("_mta-sts.example.net".into(), vec!["v=STSv1; id=x".into()]);
	dns.txt.insert(
		"_smtp._tls.example.net".into(),
		vec!["v=TLSRPTv1; rua=mailto:postmaster@example.net".into()],
	);
	// Every full-role domain publishes the MTA-STS policy host as a CNAME to
	// the hostname (see dns::records), so the fixture must publish it too.
	dns.cname.insert(
		"mta-sts.example.org".into(),
		vec!["mail.example.org".into()],
	);
	dns.cname.insert(
		"mta-sts.example.net".into(),
		vec!["mail.example.org".into()],
	);
	dns.mx
		.insert("example.org".into(), vec!["mail.example.org".into()]);
	dns.mx
		.insert("example.net".into(), vec!["mail.example.org".into()]);
	let config = config_with_override(dir.path(), "default-sel", "example.org", "per-sel");
	let mut out = Vec::new();
	let code = report(
		&config.domains,
		&config.hostname,
		config.public_ipv4,
		config.public_ipv6,
		&dns,
		&config,
		(false, &mut out),
		crate::cli::style::Progress::start("checking"),
	)
	.await;
	let text = String::from_utf8_lossy(&out);
	// The per-domain override at example.org means the report
	// must NOT mention the default selector for that domain.
	let default_line = format!("DKIM default-sel \u{2014} {default_record}");
	let override_line = format!("DKIM per-sel \u{2014} {override_record}");
	assert!(
		!text.contains(&format!("DKIM default-sel \u{2014} {override_record}")),
		"example.org must not be checked against the default selector, got: {text}"
	);
	// And it must mention the override selector for that domain.
	assert!(
		text.contains(&override_line),
		"example.org must be checked against the override selector, got: {text}"
	);
	// The other domain keeps the default.
	assert!(
		text.contains(&default_line),
		"example.net keeps the default selector, got: {text}"
	);
	assert!(
		!text.contains(&format!("DKIM per-sel \u{2014} {default_record}")),
		"example.net must not see the override selector, got: {text}"
	);
	assert_eq!(
		code,
		ExitCode::SUCCESS,
		"every record is published, the run must succeed, output was: {text}"
	);
}
