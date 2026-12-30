use super::*;

fn load(settings: &str) -> Result<Config, ConfigError> {
	use std::io::Write;
	let mut file = tempfile::NamedTempFile::new().expect("config file");
	writeln!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n{settings}"
	)
	.expect("write config");
	Config::load(file.path())
}

#[test]
fn scanner_defaults_and_overrides_load() {
	let config = load("").expect("default config");
	assert!(config.antispam.clamd_socket.is_none());
	assert!(config.scanner_hook_url.is_none());
	// The Bayesian junk default is on, the reject default is off. The
	// assertion pins both because the SMTP server relies on the same
	// numbers when it has no `[antispam]` section.
	assert_eq!(config.antispam.bayes_junk_at, DEFAULT_BAYES_JUNK_AT);
	assert_eq!(config.antispam.bayes_reject_at, None);
	let config = load("[antispam]\nclamd_socket = '/run/clamav/clamd.sock'").expect("defaults");
	assert_eq!(
		config.antispam.clamd_socket,
		Some(PathBuf::from("/run/clamav/clamd.sock"))
	);
	assert_eq!(config.antispam.clamd_on_found, ClamdOnFound::Quarantine);
	assert_eq!(config.antispam.clamd_timeout_secs, 30);
	// The default message size plus room for the headers the server adds.
	assert_eq!(
		config.antispam.clamd_max_bytes,
		25 * 1024 * 1024 + 64 * 1024
	);
	let config = load("[antispam]\nclamd_socket = '/tmp/clamd.sock'\nclamd_on_found = 'reject'\nclamd_timeout_secs = 2\nclamd_max_bytes = 131072").expect("overrides");
	assert_eq!(config.antispam.clamd_on_found, ClamdOnFound::Reject);
	assert_eq!(config.antispam.clamd_timeout_secs, 2);
	assert_eq!(config.antispam.clamd_max_bytes, 131072);
}

#[test]
fn bayes_thresholds_parse_and_default() {
	let config = load("[antispam]\nbayes_junk_at = 0.9\nbayes_reject_at = 0.99").expect("load");
	assert_eq!(config.antispam.bayes_junk_at, 0.9);
	assert_eq!(config.antispam.bayes_reject_at, Some(0.99));
}

#[test]
fn bayes_reject_at_must_not_below_junk_at() {
	let error = load("[antispam]\nbayes_junk_at = 0.95\nbayes_reject_at = 0.9")
		.expect_err("inverted bands must fail");
	let message = format!("{error:?}");
	assert!(
		message.contains("bayes_reject_at"),
		"validation must name the offending field: {message}"
	);
	assert!(
		message.contains("subset of the junked one"),
		"validation must explain the subset rule: {message}"
	);
}

#[test]
fn bayes_thresholds_must_be_in_range() {
	assert!(load("[antispam]\nbayes_junk_at = 1.5").is_err());
	assert!(load("[antispam]\nbayes_junk_at = -0.1").is_err());
	assert!(load("[antispam]\nbayes_reject_at = 2.0").is_err());
}

#[test]
fn only_one_scanner_may_be_configured() {
	let http = "scanner_hook_url = 'http://scanner.example/scan'";
	let clamd = "[antispam]\nclamd_socket = '/run/clamav/clamd.sock'";
	assert!(load(http).is_ok(), "HTTP alone must load");
	assert!(load(clamd).is_ok(), "clamd alone must load");
	match load(&format!("{http}\n{clamd}")) {
		Err(ConfigError::Invalid(message)) => assert!(message.contains(
			"clamd_socket and scanner_hook_url cannot be set together: only one scanner per server"
		)),
		_ => panic!("expected scanner conflict validation error"),
	}
}

#[test]
fn clamd_on_found_refuses_delete_and_accepts_supported_actions() {
	for action in ["quarantine", "reject"] {
		assert!(load(&format!("[antispam]\nclamd_on_found = '{action}'")).is_ok());
	}
	match load("[antispam]\nclamd_on_found = 'delete'") {
		Err(ConfigError::Parse { source, .. }) => {
			let message = source.to_string();
			assert!(message.contains("unknown variant `delete`"));
			assert!(message.contains("quarantine") && message.contains("reject"));
		}
		_ => panic!("expected invalid clamd action parse error"),
	}
}

#[test]
fn scan_authenticated_defaults_on_and_can_be_turned_off() {
	assert!(load("").expect("defaults").antispam.scan_authenticated);
	let config = load("[antispam]\nscan_authenticated = false").expect("off");
	assert!(!config.antispam.scan_authenticated);
}

#[test]
fn clamd_on_error_defaults_to_accept_and_takes_defer() {
	assert_eq!(
		load("").expect("default").antispam.clamd_on_error,
		ClamdOnError::Accept
	);
	assert_eq!(
		load("[antispam]\nclamd_on_error = 'defer'")
			.expect("defer")
			.antispam
			.clamd_on_error,
		ClamdOnError::Defer
	);
	let error = load("[antispam]\nclamd_on_error = 'drop'").expect_err("unknown value");
	assert!(
		error.to_string().contains("unknown variant `drop`"),
		"{error}"
	);
}

const CLAMD: &str = "[antispam]\nclamd_socket = '/run/clamav/clamd.sock'\n";

#[test]
fn defer_needs_clamd_to_take_every_message_the_server_accepts() {
	// 50 MiB messages against the default clamd limit: the largest ones
	// would pass unscanned, which defer promises never to allow.
	let error = load(&format!(
		"max_message_size = 52428800\n{CLAMD}clamd_on_error = 'defer'\n"
	))
	.expect_err("a message over clamd_max_bytes would pass unscanned");
	let message = error.to_string();
	assert!(
		message.contains(
			"[antispam] clamd_on_error = \"defer\" needs clamd_max_bytes (26279936) of at least \
			 max_message_size (52428800) plus 65536 for the headers the server adds"
		),
		"{message}"
	);
}

#[test]
fn defer_leaves_room_for_the_headers_added_before_the_scan() {
	// A message of exactly max_message_size is stamped with trace and
	// authentication headers before it is scanned.
	let settings = |limit: u64| {
		format!(
			"max_message_size = 52428800\n{CLAMD}clamd_on_error = 'defer'\nclamd_max_bytes = {limit}\n"
		)
	};
	let error = load(&settings(52428800)).expect_err("no room for the headers");
	assert!(error.to_string().contains("plus 65536"), "{error}");
	load(&settings(52428800 + 65536)).expect("room for the headers");
}

#[test]
fn defer_is_accepted_with_the_defaults() {
	load(&format!("{CLAMD}clamd_on_error = 'defer'\n")).expect("the defaults agree");
}

/// `settings` validated as they are, with none of what loading a file changes.
fn written(settings: &str) -> Result<(), ConfigError> {
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n{settings}"
	))
	.expect("parses");
	config.validate()
}

#[test]
fn a_file_with_a_small_clamd_size_and_a_zero_deadline_loads_with_valid_ones() {
	let config = load(&format!(
		"{CLAMD}clamd_on_error = 'accept'\nclamd_max_bytes = 1\nclamd_timeout_secs = 0\n"
	))
	.expect("a file that started the server still does");
	assert_eq!(config.antispam.clamd_max_bytes, HEADROOM_BYTES);
	assert_eq!(config.antispam.clamd_timeout_secs, DEFAULT_TIMEOUT_SECS);
	for key in ["clamd_max_bytes is 1", "clamd_timeout_secs is 0"] {
		assert!(
			config.adjusted.iter().any(|line| line.contains(key)),
			"{key}: {:?}",
			config.adjusted
		);
	}
}

#[test]
fn a_clamd_size_below_the_headers_room_or_a_zero_deadline_is_refused() {
	for (setting, key) in [
		("clamd_max_bytes = 0", "clamd_max_bytes"),
		("clamd_max_bytes = 1", "clamd_max_bytes"),
		("clamd_max_bytes = 65535", "clamd_max_bytes"),
		("clamd_timeout_secs = 0", "clamd_timeout_secs"),
	] {
		// What the writers check: the value is refused where it is new.
		let error =
			written(&format!("{CLAMD}clamd_on_error = 'accept'\n{setting}\n")).expect_err(setting);
		assert!(error.to_string().contains(key), "{setting}: {error}");
	}
	load(&format!(
		"{CLAMD}clamd_on_error = 'accept'\nclamd_max_bytes = {HEADROOM_BYTES}\n"
	))
	.expect("the room for the headers is the smallest size");
	load("[antispam]\nclamd_max_bytes = 0\nclamd_timeout_secs = 0\n")
		.expect("no scanner socket, so the limits are not used");
}

#[test]
fn the_size_rule_applies_only_to_defer_with_clamd() {
	load(&format!(
		"max_message_size = 52428800\n{CLAMD}clamd_on_error = 'accept'\n"
	))
	.expect("accept keeps its behaviour");
	load("max_message_size = 52428800\n[antispam]\nclamd_on_error = 'defer'\n")
		.expect("no clamd, nothing to scan");
}

#[test]
fn the_inbound_defaults_are_what_the_server_did_before() {
	let config = load("").expect("default config");
	let antispam = &config.antispam;
	assert_eq!(antispam.scanner_hook_on_error, ClamdOnError::Accept);
	assert_eq!(antispam.scanner_hook_timeout_secs, 30);
	assert_eq!(
		(antispam.greylist_mask_v4, antispam.greylist_mask_v6),
		(32, 128)
	);
	assert_eq!(antispam.greylist_lifetime_secs, 86_400);
	assert!(antispam.reputation);
	assert_eq!(antispam.reputation_min_observations, 3);
}

#[test]
fn the_inbound_settings_load() {
	let config = load(
		"greylist_delay_secs = 300\n[antispam]\nscanner_hook_on_error = 'defer'\n\
		 scanner_hook_timeout_secs = 5\ngreylist_mask_v4 = 24\ngreylist_mask_v6 = 64\n\
		 greylist_lifetime_secs = 604800\nreputation = false\nreputation_min_observations = 10",
	)
	.expect("loads");
	let antispam = &config.antispam;
	assert_eq!(antispam.scanner_hook_on_error, ClamdOnError::Defer);
	assert_eq!(antispam.scanner_hook_timeout_secs, 5);
	assert_eq!(
		(antispam.greylist_mask_v4, antispam.greylist_mask_v6),
		(24, 64)
	);
	assert_eq!(antispam.greylist_lifetime_secs, 604_800);
	assert!(!antispam.reputation);
	assert_eq!(antispam.reputation_min_observations, 10);
}

#[test]
fn the_reputation_fading_and_shared_domains_default_and_load() {
	let config = load("").expect("default config");
	assert_eq!(config.antispam.reputation_half_life_days, 30);
	assert!(config.antispam.reputation_shared_domains.is_empty());

	let config = load(
		"[antispam]\nreputation_half_life_days = 7\n\
		 reputation_shared_domains = [\"big.example\", \"*.mail.example\"]",
	)
	.expect("loads");
	assert_eq!(config.antispam.reputation_half_life_days, 7);
	assert_eq!(
		config.antispam.reputation_shared_domains,
		["big.example", "*.mail.example"]
	);
}

#[test]
fn the_reputation_half_life_and_shared_domains_are_bounded() {
	for (setting, key) in [
		("reputation_half_life_days = 0", "reputation_half_life_days"),
		(
			"reputation_half_life_days = 366",
			"reputation_half_life_days",
		),
		(
			"reputation_shared_domains = [\"bad..example\"]",
			"reputation_shared_domains",
		),
		(
			"reputation_shared_domains = [\"*.\"]",
			"reputation_shared_domains",
		),
	] {
		let error = load(&format!("[antispam]\n{setting}")).expect_err(setting);
		assert!(format!("{error:?}").contains(key), "{setting}: {error:?}");
	}
}

/// Each floor and ceiling refuses the file, and the error names its key.
#[test]
fn each_inbound_floor_is_enforced_and_names_its_key() {
	for (setting, key) in [
		("scanner_hook_timeout_secs = 0", "scanner_hook_timeout_secs"),
		(
			"scanner_hook_timeout_secs = 121",
			"scanner_hook_timeout_secs",
		),
		("greylist_mask_v4 = 16", "greylist_mask_v4"),
		("greylist_mask_v4 = 33", "greylist_mask_v4"),
		("greylist_mask_v6 = 32", "greylist_mask_v6"),
		("greylist_lifetime_secs = 60", "greylist_lifetime_secs"),
		(
			"greylist_lifetime_secs = 99999999",
			"greylist_lifetime_secs",
		),
		(
			"reputation_min_observations = 2",
			"reputation_min_observations",
		),
		(
			"reputation_min_observations = 0",
			"reputation_min_observations",
		),
		(
			"reputation_min_observations = 1001",
			"reputation_min_observations",
		),
	] {
		let error = load(&format!("[antispam]\n{setting}")).expect_err(setting);
		assert!(format!("{error:?}").contains(key), "{setting}: {error:?}");
	}
}

#[test]
fn the_greylist_lifetime_must_outlast_every_delay() {
	// The server's delay is longer than the lifetime.
	let error = load("greylist_delay_secs = 7200\n[antispam]\ngreylist_lifetime_secs = 3600")
		.expect_err("a triplet would be forgotten first");
	assert!(
		format!("{error:?}").contains("greylist_lifetime_secs"),
		"{error:?}"
	);
	// So is a scope's.
	let error = load(
		"domains = ['example.org']\n[antispam]\ngreylist_lifetime_secs = 3600\n\
		 [[antispam_scope]]\ndomain = 'example.org'\ngreylist_delay_secs = 7200",
	)
	.expect_err("a scope's delay counts too");
	assert!(
		format!("{error:?}").contains("greylist_lifetime_secs"),
		"{error:?}"
	);
}
