//! Tests for `verify::dns`: the report loop and the single-signature DKIM
//! startup warning.
//!
//! In a sibling file (not inline) so `src/cli/verify/dns/mod.rs` can grow with the
//! report loop without dragging the test fixtures with it.

use crate::cli::verify::dns::tests::*;
use crate::dns::Check;
use crate::spf::DnsFailure;
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::process::ExitCode;

#[derive(Default)]
pub(super) struct FakeDns {
	pub(super) txt: HashMap<String, Vec<String>>,
	pub(super) mx: HashMap<String, Vec<String>>,
	pub(super) addresses: HashMap<String, Vec<IpAddr>>,
	pub(super) ptr: HashMap<IpAddr, Vec<String>>,
	pub(super) cname: HashMap<String, Vec<String>>,
}

impl DnsLookup for FakeDns {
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
		// A CNAME is answered from the fixture: a name without one has no
		// records, which is what a healthy zone returns. Any other type is a
		// failed lookup, not an empty answer.
		let answer = matches!(kind, crate::dns::provider::RecordKind::Cname)
			.then(|| self.cname.get(name).cloned().unwrap_or_default());
		Box::pin(async move { answer.ok_or(DnsFailure::Temporary) })
	}
}

#[tokio::test]
async fn report_fails_and_prints_on_missing_records() {
	let dns = FakeDns::default();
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
	assert_eq!(code, ExitCode::FAILURE);
	let text = String::from_utf8(out).expect("utf8");
	assert!(text.contains("example.org:"), "{text}");
	assert!(text.contains("MISS"), "{text}");
}

#[tokio::test]
async fn a_record_that_is_not_ok_shows_what_to_publish_and_what_was_found() {
	let mut dns = FakeDns::default();
	dns.txt
		.insert("example.org".into(), vec!["unrelated text".into()]);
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
	assert_ne!(code, ExitCode::SUCCESS);
	let text = String::from_utf8(out).expect("utf8");
	assert!(text.contains("      expected: v=spf1 mx -all\n"), "{text}");
	assert!(text.contains("      found: unrelated text\n"), "{text}");
	assert!(text.contains("      found: nothing\n"), "{text}");
}

/// A resolver that answers nothing: every lookup fails.
struct Down;

impl DnsLookup for Down {
	fn txt(
		&self,
		_name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	fn addresses(
		&self,
		_name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsFailure>> + Send + '_>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	fn mx(
		&self,
		_name: &str,
	) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send + '_>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
}

#[tokio::test]
async fn a_record_that_was_not_answered_is_not_shown_as_absent() {
	let mut out = Vec::new();
	let config: Config = toml::from_str(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n\
		 [dns_publish]\nskip = ['mta-sts']\n",
	)
	.expect("config");
	let code = report(
		&["example.org".to_string()],
		"mail.example.org",
		None,
		None,
		&Down,
		&config,
		(false, &mut out),
		crate::cli::style::Progress::start("checking"),
	)
	.await;
	assert_ne!(code, ExitCode::SUCCESS);
	let text = String::from_utf8(out).expect("utf8");
	assert!(text.contains("      found: lookup failed\n"), "{text}");
	assert!(text.contains("skipped by configuration"), "{text}");
	assert!(!text.contains("found: nothing"), "{text}");
}

fn check(status: Status) -> Check {
	Check {
		kind: "X".into(),
		name: "n".into(),
		status,
		detail: "d".into(),
	}
}

#[test]
fn symbols_cover_every_status() {
	assert_eq!(symbol(&check(Status::Ok).status), "ok  ");
	assert_eq!(symbol(&check(Status::Missing).status), "MISS");
	assert_eq!(symbol(&check(Status::LookupError).status), "err ");
	assert_eq!(symbol(&check(Status::Skipped).status), "skip");
}

#[test]
fn emit_single_signature_warning_writes_when_dkim_has_no_rsa() {
	// The warning the operator sees is exactly what the helper produces.
	// Captured through an in-memory writer so the assertion does not
	// race with anything else writing to stderr.
	let config: Config = toml::from_str(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"

[dkim]
selector = "mail"
key_file = "/etc/mail/dkim.pem"
"#,
	)
	.expect("config");
	let mut err = Vec::new();
	emit_single_signature_warning(&config, &mut err);
	let text = String::from_utf8(err).expect("utf8");
	assert!(
		text.contains("warning:"),
		"emission must use the `warning:` prefix: {text}"
	);
	assert!(
		text.contains("signs with one key only"),
		"emission must reuse the shared helper text: {text}"
	);
}

#[test]
fn emit_single_signature_warning_is_silent_when_both_rsa_fields_are_set() {
	// Symmetric to the previous test: a fully-configured DKIM section
	// must not produce a warning through this call site either.
	let config: Config = toml::from_str(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"

[dkim]
selector = "mail"
key_file = "/etc/mail/dkim.pem"
rsa_selector = "rsa1"
rsa_key_file = "/etc/mail/rsa.pem"
"#,
	)
	.expect("config");
	let mut err = Vec::new();
	emit_single_signature_warning(&config, &mut err);
	assert!(
		err.is_empty(),
		"both RSA fields set: warning must not be written, got {err:?}"
	);
}

#[test]
fn emit_single_signature_warning_is_silent_without_a_dkim_section() {
	// The unsigned-server case is a separate finding (no [dkim] at
	// all); this call site must not surface it.
	let config: Config = toml::from_str(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
"#,
	)
	.expect("config");
	let mut err = Vec::new();
	emit_single_signature_warning(&config, &mut err);
	assert!(
		err.is_empty(),
		"absent [dkim] must stay silent, got {err:?}"
	);
}

#[test]
fn run_with_writers_writes_the_warning_before_dns_lookups() {
	// `crate::cli::verify::dns::run_with_writers` is the entry point the dispatcher
	// calls; the warning must land in the caller-supplied `err`
	// writer before the function touches DNS. The hostname used here
	// (`example.invalid`) is reserved by RFC 2606 to never resolve,
	// so the test does not depend on the host's real DNS state and
	// always finishes quickly with FAILURE (lookup error).
	let config: Config = toml::from_str(
		r#"
hostname = "example.invalid"
data_dir = "/var/lib/mail"
domains = ["example.invalid"]

[dkim]
selector = "mail"
key_file = "/etc/mail/dkim.pem"
"#,
	)
	.expect("config");
	let mut out = Vec::new();
	let mut err = Vec::new();
	let _ = run_with_writers(&config, false, &mut out, &mut err);
	let err_text = String::from_utf8_lossy(&err);
	assert!(
		err_text.contains("warning:"),
		"`verify-dns` call site must write the warning to err before DNS: {err_text}"
	);
	assert!(
		err_text.contains("signs with one key only"),
		"`verify-dns` call site must reuse the shared helper text: {err_text}"
	);
}

#[test]
fn run_with_writers_is_silent_when_both_rsa_fields_are_set() {
	// Symmetric to the previous test: a fully-configured DKIM section
	// must not surface a warning through `verify-dns` either.
	let config: Config = toml::from_str(
		r#"
hostname = "example.invalid"
data_dir = "/var/lib/mail"
domains = ["example.invalid"]

[dkim]
selector = "mail"
key_file = "/etc/mail/dkim.pem"
rsa_selector = "rsa1"
rsa_key_file = "/etc/mail/rsa.pem"
"#,
	)
	.expect("config");
	let mut out = Vec::new();
	let mut err = Vec::new();
	let _ = run_with_writers(&config, false, &mut out, &mut err);
	let err_text = String::from_utf8_lossy(&err);
	assert!(
		!err_text.contains("signs with one key only"),
		"both RSA fields set: verify-dns must not emit the warning: {err_text}"
	);
}

#[test]
fn dkim_selectors_prefer_rotation_state_selector_over_configured() {
	// After the rotator runs, the ed25519 selector actually in service is
	// the one persisted in `<data_dir>/dkim-rotation.json`, not the one
	// the operator wrote in the config file. The verifier must check the
	// live selector or it will report a missing DKIM record that the
	// operator already published.
	let dir = tempfile::tempdir().expect("tempdir");
	let state = crate::dkim::rotate::RotationState {
		selector: "ed-rotated".into(),
		key_file: std::path::PathBuf::from("rotated.key"),
		rotated_at: 31 * 86_400,
		previous: None,
		pending: None,
		rsa: None,
	};
	std::fs::write(
		dir.path().join("dkim-rotation.json"),
		serde_json::to_vec(&state).expect("state JSON"),
	)
	.expect("write state");
	let config: Config = toml::from_str(&format!(
		r#"
hostname = "mail.example.org"
data_dir = "{}"
domains = ["example.org"]

[dkim]
selector = "ed-original"
key_file = "/etc/mail/dkim.pem"
rsa_selector = "rsa-stable"
rsa_key_file = "/etc/mail/rsa.pem"
"#,
		dir.path().display(),
	))
	.expect("config");
	let selectors = dkim_default_selectors(&config).expect("selectors");
	assert_eq!(
		selectors,
		vec!["ed-rotated".to_string(), "rsa-stable".to_string()],
		"verify-dns must use the rotated ed25519 selector with the configured RSA selector appended"
	);
}

#[test]
fn dkim_selectors_fall_back_to_configured_when_state_is_absent() {
	// First start, before the rotator has run: there is no state file, so
	// the helper must use whatever the operator configured.
	let dir = tempfile::tempdir().expect("tempdir");
	let config: Config = toml::from_str(&format!(
		r#"
hostname = "mail.example.org"
data_dir = "{}"
domains = ["example.org"]

[dkim]
selector = "ed-original"
key_file = "/etc/mail/dkim.pem"
"#,
		dir.path().display(),
	))
	.expect("config");
	let selectors = dkim_default_selectors(&config).expect("selectors");
	assert_eq!(
		selectors,
		vec!["ed-original".to_string()],
		"absent state file must fall back to the configured selector"
	);
}

#[test]
fn dkim_selectors_fail_on_invalid_rotation_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("dkim-rotation.json"), "invalid JSON").expect("state");
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n[dkim]\nselector = 'ed-original'\nkey_file = '/etc/mail/dkim.pem'\n",
		dir.path().display(),
	))
	.expect("config");
	let error = dkim_default_selectors(&config).expect_err("invalid state must be an error");
	assert!(
		error.to_string().contains("dkim-rotation.json"),
		"error must name the state file, got: {error}"
	);
}

#[test]
fn on_a_terminal_each_record_carries_its_symbol_inside_the_width() {
	use crate::cli::term::table::tests::base::visible;
	use crate::cli::term::{Decor, fake};
	let dns = FakeDns::default();
	let mut out = Vec::new();
	let config: Config = toml::from_str(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\ndomains = ['example.org']\n",
	)
	.expect("config");
	let runtime = tokio::runtime::Runtime::new().expect("runtime");
	let _ = fake::with_stdout(Decor::coloured(40), || {
		runtime.block_on(report(
			&["example.org".to_string()],
			"mail.example.org",
			None,
			None,
			&dns,
			&config,
			(false, &mut out),
			crate::cli::style::Progress::start("checking"),
		))
	});
	let text = String::from_utf8(out).expect("utf8");
	assert!(text.contains("\x1b[31m✘ missing"), "{text}");
	for line in text.lines().map(visible) {
		// A value to publish is never cut, so it can be copied whole.
		let value = line.trim_start();
		if value.starts_with("expected:") || value.starts_with("found:") {
			continue;
		}
		assert!(line.chars().count() <= 40, "{line:?}");
		assert!(!line.contains("MISS"), "{line:?}");
	}
	assert!(
		text.lines().any(|line| visible(line) == "example.org:"),
		"{text}"
	);
}
