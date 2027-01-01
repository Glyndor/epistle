//! How the answers are written, as text and as JSON.

use super::base::FakeDns;
use crate::cli::verify::dns::tests::*;

/// The output of a run over `example.org` against `dns`.
async fn output(dns: &FakeDns, json: bool) -> String {
	let config: Config = toml::from_str(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n",
	)
	.expect("config");
	let mut out = Vec::new();
	let _ = report(
		&config.domains,
		&config.hostname,
		None,
		None,
		dns,
		&config,
		(json, &mut out),
		crate::cli::style::Progress::start("checking"),
	)
	.await;
	String::from_utf8(out).expect("utf8")
}

#[tokio::test]
async fn an_empty_exchanger_is_shown_as_the_root() {
	let mut dns = FakeDns::default();
	dns.mx.insert("example.org".into(), vec![String::new()]);

	let text = output(&dns, false).await;
	assert!(text.contains("      found: .\n"), "{text}");

	let result: serde_json::Value = serde_json::from_str(&output(&dns, true).await).expect("JSON");
	let mx = result["groups"][1]["checks"]
		.as_array()
		.expect("checks")
		.iter()
		.find(|check| check["kind"] == "MX")
		.expect("an MX check");
	assert_eq!(mx["found"], serde_json::json!(["."]), "{result}");
}

#[tokio::test]
async fn a_line_break_in_an_answer_does_not_add_a_line() {
	let mut dns = FakeDns::default();
	dns.txt
		.insert("example.org".into(), vec!["a\n      found: forged".into()]);

	let text = output(&dns, false).await;
	assert!(
		text.contains("      found: a\\n      found: forged\n"),
		"{text}"
	);
	assert!(!text.contains("\n      found: forged"), "{text}");
}
