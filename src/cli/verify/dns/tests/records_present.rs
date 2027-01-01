//! The report of `verify-dns` on a zone whose records are all published: it
//! succeeds. In a sibling file so `base.rs` stays under its line limit.

use super::base::FakeDns;
use crate::cli::verify::dns::tests::*;
use std::process::ExitCode;

#[tokio::test]
async fn report_succeeds_when_records_present() {
	let mut dns = FakeDns::default();
	dns.mx
		.insert("example.org".into(), vec!["mail.example.org".into()]);
	dns.txt
		.insert("example.org".into(), vec!["v=spf1 mx -all".into()]);
	dns.txt
		.insert("_dmarc.example.org".into(), vec!["v=DMARC1; p=none".into()]);
	dns.txt
		.insert("_mta-sts.example.org".into(), vec!["v=STSv1; id=1".into()]);
	dns.txt.insert(
		"_smtp._tls.example.org".into(),
		vec!["v=TLSRPTv1; rua=mailto:tlsrpt@example.org".into()],
	);
	// The hostname resolves, the PTR confirms the round trip, and the
	// configured addresses are None so the host check falls back to the
	// resolver's answer.
	dns.addresses.insert(
		"mail.example.org".into(),
		vec!["203.0.113.10".parse().unwrap()],
	);
	dns.ptr.insert(
		"203.0.113.10".parse().unwrap(),
		vec!["mail.example.org".into()],
	);
	// Every full-role domain publishes the MTA-STS policy host as a CNAME to
	// the hostname (see dns::records), so the fixture must publish it too.
	dns.cname.insert(
		"mta-sts.example.org".into(),
		vec!["mail.example.org".into()],
	);
	let mut out = Vec::new();
	let config: Config = toml::from_str(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n",
	)
	.expect("config");
	let code = report(
		&["example.org".to_string()],
		"mail.example.org",
		None,
		None,
		&dns,
		&config,
		(false, &mut out),
		crate::cli::style::Progress::start("checking"),
	)
	.await;
	assert_eq!(code, ExitCode::SUCCESS);
}
