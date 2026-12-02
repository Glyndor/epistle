//! The minimal configuration of the certificates container: what it keeps,
//! what it never carries, and how it is written.

use super::*;
use std::os::unix::fs::PermissionsExt;

/// A configuration as `mail` serves it, with everything the certificates
/// container must never hold: an account and its password hash, the hash of
/// the API token, the DKIM key path and the SRS secret.
fn full(data_dir: &Path) -> String {
	format!(
		"hostname = 'mail.example.org'\n\
		 data_dir = '{}'\n\
		 domains = ['example.org']\n\
		 srs_secret = 'srs-secret-value'\n\
		 [[accounts]]\nname = 'alice'\naddresses = ['alice@example.org']\n\
		 password_hash = '$argon2id$not-a-real-hash'\n\
		 [api]\ntoken_hash = 'sha256:{}'\n\
		 [dkim]\nselector = 'mail'\nkey_file = '/keys/dkim-private.pem'\n\
		 [acme]\ndirectory_url = 'https://acme.invalid/dir'\n\
		 domains = ['mail.example.org']\nchallenge = 'dns-01'\n\
		 [dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken_env = 'EPI_DNS_TOKEN'\n",
		data_dir.display(),
		"0".repeat(64),
	)
}

fn table(text: &str) -> toml::Table {
	text.parse().expect("the minimal configuration is TOML")
}

/// Whatever the full configuration holds, none of the hashes, keys or
/// secrets `mail` keeps reaches the file.
#[test]
fn the_minimal_configuration_carries_no_hash_no_key_and_no_account() {
	let text = render(&full(Path::new("/var/lib/epistle"))).expect("render");
	for needle in [
		"password_hash",
		"token_hash",
		"[api]",
		"0000000000",
		"argon2id",
		"dkim",
		"key_file",
		"srs_secret",
		"srs-secret-value",
		"accounts",
		"alice",
	] {
		assert!(
			!text.contains(needle),
			"{needle} reached the certificates container:\n{text}"
		);
	}
}

#[test]
fn the_minimal_configuration_keeps_what_the_role_needs() {
	let text = render(&full(Path::new("/var/lib/epistle"))).expect("render");
	let parsed = table(&text);
	let mut keys: Vec<&str> = parsed.keys().map(String::as_str).collect();
	keys.sort_unstable();
	assert_eq!(keys, ["acme", "data_dir", "dns", "domains", "hostname"]);
	assert_eq!(parsed["hostname"].as_str(), Some("mail.example.org"));
	assert_eq!(parsed["data_dir"].as_str(), Some("/var/lib/epistle"));
	assert_eq!(parsed["acme"]["challenge"].as_str(), Some("dns-01"));
	assert_eq!(
		parsed["acme"]["directory_url"].as_str(),
		Some("https://acme.invalid/dir")
	);
	assert_eq!(parsed["dns"]["provider"].as_str(), Some("cloudflare"));
	assert_eq!(parsed["dns"]["token_env"].as_str(), Some("EPI_DNS_TOKEN"));
}

/// The account the process drops to and the alias domains the hand-off
/// accepts are part of what the role reads.
#[test]
fn the_minimal_configuration_keeps_the_account_it_drops_to_and_the_aliases() {
	let text = render(
		"hostname = 'mail.example.org'\ndata_dir = '/d'\n\
		 [privileges]\nuser = 'epistle'\n\
		 [domain_aliases]\n'old.example.org' = 'example.org'\n",
	)
	.expect("render");
	let parsed = table(&text);
	assert_eq!(parsed["privileges"]["user"].as_str(), Some("epistle"));
	assert_eq!(
		parsed["domain_aliases"]["old.example.org"].as_str(),
		Some("example.org")
	);
}

#[test]
fn a_configuration_without_a_host_name_or_a_data_dir_is_refused() {
	let error = render("data_dir = '/d'\n").expect_err("no hostname");
	assert!(error.contains("hostname"), "{error}");
	let error = render("hostname = 'mail.example.org'\n").expect_err("no data_dir");
	assert!(error.contains("data_dir"), "{error}");
	let error = render("hostname = [").expect_err("not TOML");
	assert!(error.contains("not valid TOML"), "{error}");
}

/// The file loads through the strict loader, and what it holds meets what
/// `--role certs` asks of a configuration.
#[test]
fn the_certificates_role_can_start_from_the_minimal_file() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(&mail_config, full(&data_dir)).expect("config");
	std::fs::set_permissions(&mail_config, std::fs::Permissions::from_mode(0o600)).expect("mode");
	write(&data_dir, &mail_config).expect("write");
	let config = crate::config::Config::load(&file(&data_dir)).expect("the strict loader reads it");
	assert!(config.accounts.is_empty(), "no account");
	assert!(config.api.is_none(), "no API token hash");
	assert!(config.dkim.is_none(), "no DKIM key path");
	crate::cli::serve::certs_requirements(&config).expect("what the role renews with is there");
}

#[test]
fn it_is_written_owner_only_in_a_private_directory_and_only_when_it_changes() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(&mail_config, full(&data_dir)).expect("config");

	let line = write(&data_dir, &mail_config).expect("first write");
	assert_eq!(line, Some(format!("wrote {}", file(&data_dir).display())));
	let mode = |path: &Path| std::fs::metadata(path).expect("stat").permissions().mode() & 0o777;
	assert_eq!(mode(&file(&data_dir)), 0o600);
	assert_eq!(mode(&dir(&data_dir)), 0o700);

	assert_eq!(
		write(&data_dir, &mail_config).expect("second write"),
		None,
		"an up-to-date file is left alone"
	);

	std::fs::write(
		&mail_config,
		full(&data_dir).replace("zone = 'example.org'", "zone = 'other.example.org'"),
	)
	.expect("changed config");
	assert!(write(&data_dir, &mail_config).expect("third").is_some());
	let text = std::fs::read_to_string(file(&data_dir)).expect("read");
	assert!(text.contains("other.example.org"), "{text}");
}

#[test]
fn removing_it_takes_the_file_and_the_directory_and_is_idempotent() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(&mail_config, full(&data_dir)).expect("config");
	write(&data_dir, &mail_config).expect("write");
	assert!(remove(&data_dir).expect("remove").is_some());
	assert!(!file(&data_dir).exists());
	assert!(!dir(&data_dir).exists());
	assert_eq!(remove(&data_dir).expect("again"), None);
}

#[test]
fn the_compose_file_says_whether_the_split_runs_and_where_mail_reads_its_config() {
	let split = r#"{"services":{"mail":{"command":["serve","--config","/etc/epistle/mail.toml","--role","mail"]},"certs":{}}}"#;
	let plain =
		r#"{"services":{"mail":{"command":["serve","--config","/etc/epistle/mail.toml"]}}}"#;
	assert_eq!(
		mail_config_if_split(split).expect("split"),
		Some(PathBuf::from("/etc/epistle/mail.toml"))
	);
	assert_eq!(mail_config_if_split(plain).expect("plain"), None);
	assert!(mail_config_if_split("not json").is_err());
}

/// `dns provider set` and `unset` refresh the file only for a stack that
/// runs `certs`.
#[test]
fn a_refresh_writes_the_file_only_for_a_stack_that_runs_certs() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(&mail_config, full(&data_dir)).expect("config");
	let compose = crate::cli::init::compose_file_path(&data_dir);
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose dir");

	std::fs::write(&compose, r#"{"services":{"mail":{}}}"#).expect("compose");
	assert_eq!(refresh(&data_dir, &mail_config).expect("plain"), None);
	assert!(!file(&data_dir).exists(), "no certs, no file");

	std::fs::write(&compose, r#"{"services":{"mail":{},"certs":{}}}"#).expect("compose");
	assert!(refresh(&data_dir, &mail_config).expect("split").is_some());
	assert!(file(&data_dir).is_file());
}
