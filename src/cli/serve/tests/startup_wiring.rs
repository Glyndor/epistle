//! The start hands the configured SubjectPass band and the configured
//! deleted-message retention to the parts that use them.

use crate::config::Config;
use std::path::Path;

/// A configuration read without validation: enabling SubjectPass needs a
/// `[database]`, which these tests do not set up, and the start-up wiring
/// under test does not depend on it.
fn config(extra: &str, data_dir: &Path) -> Config {
	let text = format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org']\n{extra}",
		data_dir
	);
	Config::parse_text_lenient(&text, Path::new("mail.toml")).expect("config")
}

#[test]
fn the_subjectpass_built_at_startup_takes_the_configured_band() {
	let dir = tempfile::tempdir().expect("data directory");
	let config = config(
		"[subjectpass]\nenabled = true\nuncertain_low = 0.2\nuncertain_high = 0.8\n",
		dir.path(),
	);
	let pass = super::super::startup::subjectpass(&config, true)
		.expect("the key opens")
		.expect("enabled with a database");
	// 0.25 lies inside the configured band and outside the default 0.35 to 0.65.
	assert!(pass.is_uncertain(0.25));
	assert!(!pass.is_uncertain(0.1));
	assert!(!pass.is_uncertain(0.9));
}

#[test]
fn the_retention_the_api_is_given_is_the_configured_one() {
	let dir = tempfile::tempdir().expect("data directory");
	let config = config("[storage]\ndeleted_retention_days = 30\n", dir.path());
	assert_eq!(super::super::tasks::retention_days(&config), 30);
}
