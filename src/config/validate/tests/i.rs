//! Validation tests for SubjectPass: enabling the signed-retry-token
//! opt-in without a `[database]` section is a logical impossibility
//! (the uncertain band needs the Bayesian score to test against), so the
//! validator refuses the configuration at load time.
//!
//! Split out of `src/config/validate/tests/base.rs` to stay under the line limit, matching
//! the precedent set by the alert tests in `src/config/validate/tests/c.rs`, the
//! tenant tests in `src/config/validate/tests/d.rs`, the SRS tests in
//! `src/config/validate/tests/e.rs`, the database TLS tests in `src/config/validate/tests/f.rs`,
//! the postmaster tests in `src/config/validate/tests/g.rs`, and the IDNA tests in
//! `src/config/validate/tests/h.rs`.

use super::base::config_from;

#[test]
fn subjectpass_requires_a_database() {
	// `subjectpass.enabled = true` without a `[database]` section is
	// refused at validate time with a message that names the field and
	// points at the fix (add `[database]` or set `enabled = false`).
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["example.org"]

subjectpass = { enabled = true }

[[listeners]]
kind = "smtp"
"#,
	);
	let err = result.expect_err("subjectpass without a database must be rejected");
	let message = format!("{err:?}");
	assert!(
		message.contains("subjectpass"),
		"expected the error to name the field, got {message:?}"
	);
	assert!(
		message.contains("database"),
		"expected the error to mention the missing database, got {message:?}"
	);
}

#[test]
fn subjectpass_with_a_database_passes_validation() {
	// The same opt-in with a `[database]` section is accepted: the
	// uncertain band has a Bayesian score to test against, so the
	// validator does not intervene.
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["example.org"]

subjectpass = { enabled = true }

[database]
url = "postgres://user:pass@db/mail?sslmode=verify-full"

[[listeners]]
kind = "smtp"
"#,
	);
	assert!(result.is_ok(), "subjectpass with a database must validate");
}

#[test]
fn subjectpass_off_does_not_require_a_database() {
	// The default `subjectpass.enabled = false` is the historical
	// behaviour (band acts only with an LLM hook); without a database,
	// the validator accepts the configuration.
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["example.org"]

[[listeners]]
kind = "smtp"
"#,
	);
	assert!(
		result.is_ok(),
		"subjectpass off must not require a database"
	);
}

/// Loads a configuration file holding `subjectpass` (an inline table) through
/// `Config::load`, the way the server reads it.
fn load_with_subjectpass(subjectpass: &str) -> Result<crate::config::Config, String> {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("epistle.toml");
	let body = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\nsubjectpass = {subjectpass}\n\n[[listeners]]\nkind = \"smtp\"\n",
		dir.path().canonicalize().expect("canonical data dir")
	);
	std::fs::write(&path, body).expect("write config");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
	crate::config::Config::load(&path).map_err(|error| error.to_string())
}

#[test]
fn a_disabled_subjectpass_with_an_inverted_band_loads() {
	// The band is checked only when SubjectPass is on: a section that is off
	// is not refused for thresholds it never uses.
	let result =
		load_with_subjectpass("{ enabled = false, uncertain_low = 0.7, uncertain_high = 0.3 }");
	assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn an_enabled_subjectpass_with_an_inverted_band_is_refused_naming_the_field() {
	let Err(error) =
		load_with_subjectpass("{ enabled = true, uncertain_low = 0.7, uncertain_high = 0.3 }")
	else {
		panic!("an inverted band must be refused when enabled");
	};
	assert!(error.contains("[subjectpass] uncertain_low"), "{error}");
}
