//! The bounds and the default of `[audit]`.

use crate::config::Config;

fn config(extra: &str) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/epistle'\n{extra}"
	))
	.expect("parse")
}

#[test]
fn nothing_is_kept_unless_asked_and_ten_years_is_the_most() {
	assert_eq!(config("").audit.keep_days, 0);
	assert_eq!(config("[audit]\n").audit.keep_days, 0);
	assert!(
		config("[audit]\nkeep_days = 3650\n")
			.validate_audit()
			.is_ok()
	);
	assert!(
		config("[audit]\nkeep_days = 3651\n")
			.validate_audit()
			.is_err()
	);
}
