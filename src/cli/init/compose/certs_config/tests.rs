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
	let text = render(&full(Path::new("/var/lib/epistle")), None).expect("render");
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
	let text = render(&full(Path::new("/var/lib/epistle")), None).expect("render");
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
		None,
	)
	.expect("render");
	let parsed = table(&text);
	assert_eq!(parsed["privileges"]["user"].as_str(), Some("epistle"));
	assert_eq!(
		parsed["domain_aliases"]["old.example.org"].as_str(),
		Some("example.org")
	);
}

/// The connections of `certs` follow the TLS key exchange chosen for `mail`:
/// the key is copied as written, and a configuration without it stays without
/// it, which leaves the default in both.
#[test]
fn the_tls_key_exchange_setting_is_copied_only_when_it_is_written() {
	let served = full(Path::new("/var/lib/epistle"));
	let absent = render(&served, None).expect("render");
	assert!(
		!table(&absent).contains_key("tls_hybrid_key_exchange"),
		"{absent}"
	);
	for value in [false, true] {
		let source = format!("tls_hybrid_key_exchange = {value}\n{served}");
		let text = render(&source, None).expect("render");
		let copied = table(&text)
			.get("tls_hybrid_key_exchange")
			.and_then(toml::Value::as_bool);
		assert_eq!(copied, Some(value), "{text}");
	}
}

#[test]
fn a_configuration_without_a_host_name_or_a_data_dir_is_refused() {
	let error = render("data_dir = '/d'\n", None).expect_err("no hostname");
	assert!(error.contains("hostname"), "{error}");
	let error = render("hostname = 'mail.example.org'\n", None).expect_err("no data_dir");
	assert!(error.contains("data_dir"), "{error}");
	let error = render("hostname = [", None).expect_err("not TOML");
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

/// The domains a `domain add` writes to the state file are the ones `mail`
/// serves, and the container reads a file of its own. The names and aliases
/// of the state file are written into that file, so the container accepts an
/// `[acme]` name under a domain the state file adds.
#[test]
fn the_domains_the_state_file_hosts_are_written_for_the_container() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(
		crate::domain::state::path(&data_dir),
		"[[domain]]\nname = 'example.org'\n\n[[domain]]\nname = 'new.example'\n\n\
		 [aliases]\n'alias.example' = 'new.example'\n",
	)
	.expect("state file");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(
		&mail_config,
		full(&data_dir).replace(
			"domains = ['mail.example.org']",
			"domains = ['mail.example.org', 'mta-sts.new.example']",
		),
	)
	.expect("config");
	write(&data_dir, &mail_config).expect("write");
	// The container mounts its own directory and not the data directory, so
	// it reads the file as it is there, with no state file beside it.
	let container = root.path().join("container");
	std::fs::create_dir_all(&container).expect("container dir");
	let text = std::fs::read_to_string(file(&data_dir))
		.expect("read")
		.replace(
			&data_dir.display().to_string(),
			&container.display().to_string(),
		);
	let container_file = container.join(NAME);
	std::fs::write(&container_file, text).expect("copy");
	std::fs::set_permissions(&container_file, std::fs::Permissions::from_mode(0o600))
		.expect("mode");
	let config =
		crate::config::Config::load(&container_file).expect("the container's loader accepts it");
	assert!(
		config.domains.iter().any(|domain| domain == "new.example"),
		"{:?}",
		config.domains
	);
	assert_eq!(
		config
			.domain_aliases
			.get("alias.example")
			.map(String::as_str),
		Some("new.example")
	);
}

/// Without a state file the names the configuration file lists are written,
/// and no alias table is added.
#[test]
fn without_a_state_file_the_configuration_names_are_written() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	let text = render(&full(&data_dir), None).expect("render");
	let parsed = table(&text);
	assert_eq!(parsed["domains"].as_array().map(Vec::len), Some(1));
	assert_eq!(parsed["domains"][0].as_str(), Some("example.org"));
	assert!(!parsed.contains_key("domain_aliases"), "{text}");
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

fn stage(root: &Path) -> (PathBuf, PathBuf) {
	let data_dir = root.join("data");
	let mail_config = root.join("mail.toml");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(&mail_config, full(&data_dir)).expect("config");
	(data_dir, mail_config)
}

/// A file outside data_dir that a link must never reach.
fn outside(root: &Path) -> (PathBuf, PathBuf) {
	let folder = root.join("external");
	std::fs::create_dir_all(&folder).expect("external dir");
	let target = folder.join("mail.toml");
	std::fs::write(&target, "original").expect("original");
	std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).expect("mode");
	(folder, target)
}

fn untouched(target: &Path) {
	assert_eq!(std::fs::read_to_string(target).expect("read"), "original");
	let mode = std::fs::metadata(target)
		.expect("stat")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o640, "the mode outside is not changed");
}

/// `mail` could write data_dir before the split mounted the directory
/// read-only, so a link it left in the place of the directory must not carry
/// the write or the removal to the configuration it names.
#[test]
fn a_link_in_the_place_of_the_directory_is_refused_and_nothing_outside_changes() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	let (folder, target) = outside(root.path());
	std::os::unix::fs::symlink(&folder, dir(&data_dir)).expect("link");

	let error = write(&data_dir, &mail_config).expect_err("a link is not followed");
	assert!(error.contains("not a directory of its own"), "{error}");
	let error = remove(&data_dir).expect_err("a link is not followed");
	assert!(error.contains("not a directory of its own"), "{error}");
	let error = read(&data_dir).expect_err("a link is not followed");
	assert!(error.contains("not a directory of its own"), "{error}");
	untouched(&target);
	assert!(
		std::fs::symlink_metadata(dir(&data_dir))
			.expect("stat")
			.file_type()
			.is_symlink(),
		"the link is left for the operator"
	);
}

#[test]
fn a_link_in_the_place_of_the_file_is_refused_and_its_target_is_left_alone() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	let (_folder, target) = outside(root.path());
	std::fs::create_dir_all(dir(&data_dir)).expect("dir");
	std::os::unix::fs::symlink(&target, file(&data_dir)).expect("link");

	assert!(write(&data_dir, &mail_config).is_err());
	assert!(remove(&data_dir).is_err());
	assert!(read(&data_dir).is_err());
	untouched(&target);
	assert!(
		std::fs::symlink_metadata(file(&data_dir))
			.expect("stat")
			.file_type()
			.is_symlink()
	);
}

/// A fifo in the place of the file does not park the command: it is an error
/// at once.
#[test]
fn a_fifo_in_the_place_of_the_file_is_an_error_and_not_a_wait() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	std::fs::create_dir_all(dir(&data_dir)).expect("dir");
	let name =
		std::ffi::CString::new(file(&data_dir).as_os_str().as_encoded_bytes()).expect("name");
	// SAFETY: `name` is a valid NUL-terminated path for the whole call.
	assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
	let (sender, receiver) = std::sync::mpsc::channel();
	let worker_dir = data_dir.clone();
	std::thread::spawn(move || {
		let _ = sender.send((
			write(&worker_dir, &mail_config).is_err(),
			read(&worker_dir).is_err(),
			remove(&worker_dir).is_err(),
		));
	});
	let answered = receiver
		.recv_timeout(std::time::Duration::from_secs(5))
		.expect("a fifo is refused without waiting");
	assert_eq!(answered, (true, true, true));
}

/// The modes are set again on every call, so a file and a directory made
/// wider are repaired even when the bytes are right.
#[test]
fn an_unchanged_file_still_gets_its_modes_back() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	write(&data_dir, &mail_config).expect("first");
	std::fs::set_permissions(file(&data_dir), std::fs::Permissions::from_mode(0o644))
		.expect("mode");
	std::fs::set_permissions(dir(&data_dir), std::fs::Permissions::from_mode(0o755)).expect("mode");
	assert_eq!(write(&data_dir, &mail_config).expect("second"), None);
	let mode = |path: PathBuf| std::fs::metadata(path).expect("stat").permissions().mode() & 0o777;
	assert_eq!(mode(file(&data_dir)), 0o600);
	assert_eq!(mode(dir(&data_dir)), 0o700);
	crate::config::Config::load(&file(&data_dir)).expect("the strict loader reads it again");
}

/// The container mounts each provider file at the path it has on the host,
/// so a relative one is refused before anything is written or stopped.
#[test]
fn a_relative_provider_file_is_refused_by_name() {
	let with = |line: &str| {
		format!(
			"hostname = 'mail.example.org'\ndata_dir = '/d'\n[dns]\nprovider = 'gcloud'\nzone = 'example.org'\n{line}\n"
		)
	};
	let error = render(&with("token_file = 'rel/token'"), None).expect_err("relative");
	assert!(
		error.contains("example.org")
			&& error.contains("token_file")
			&& error.contains("rel/token"),
		"{error}"
	);
	let error = render(&with("credentials_file = 'sa.json'"), None).expect_err("relative");
	assert!(
		error.contains("credentials_file") && error.contains("absolute"),
		"{error}"
	);
	render(&with("credentials_file = '/etc/epistle/sa.json'"), None).expect("absolute");
}

/// A credential written inline in `[dns]` belongs to the container that
/// writes the zone, so it is copied; the line says so, to move it out.
#[test]
fn an_inline_credential_is_named_when_the_file_is_written() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	std::fs::write(
		&mail_config,
		format!(
			"hostname = 'mail.example.org'\ndata_dir = '{}'\n[dns]\nprovider = 'cloudflare'\nzone = 'example.org'\ntoken = 'inline-secret'\n",
			data_dir.display()
		),
	)
	.expect("config");
	let line = write(&data_dir, &mail_config)
		.expect("write")
		.expect("line");
	assert!(line.contains("inline"), "{line}");
}

/// An `[acme] domains` name under a domain the state file no longer hosts is
/// left out of the container's file, as the merge of `init` leaves it out;
/// the host name and the names under a hosted domain stay.
#[test]
fn acme_names_under_a_domain_no_longer_hosted_are_left_out() {
	let root = tempfile::tempdir().expect("tempdir");
	let data_dir = root.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(
		crate::domain::state::path(&data_dir),
		"[[domain]]\nname = 'example.org'\n",
	)
	.expect("state file");
	let mail_config = root.path().join("mail.toml");
	std::fs::write(
		&mail_config,
		full(&data_dir).replace(
			"domains = ['mail.example.org']",
			"domains = ['mail.example.org', 'mta-sts.gone.example', 'mta-sts.example.org']",
		),
	)
	.expect("config");
	write(&data_dir, &mail_config).expect("write");
	let parsed = table(&std::fs::read_to_string(file(&data_dir)).expect("container file"));
	let names: Vec<&str> = parsed["acme"]["domains"]
		.as_array()
		.expect("acme domains")
		.iter()
		.filter_map(toml::Value::as_str)
		.collect();
	assert_eq!(names, ["mail.example.org", "mta-sts.example.org"]);
}

/// A state file that cannot be parsed is an error that names its path, and
/// the container file already on disk is left byte-identical.
#[test]
fn an_unreadable_state_file_leaves_the_container_file_as_it_was() {
	let root = tempfile::tempdir().expect("tempdir");
	let (data_dir, mail_config) = stage(root.path());
	write(&data_dir, &mail_config).expect("first write");
	let before = std::fs::read(file(&data_dir)).expect("container file");
	let state_path = crate::domain::state::path(&data_dir);
	std::fs::write(&state_path, "[[domain]\nname = ").expect("state file");
	let error = write(&data_dir, &mail_config).expect_err("an unparsable state file");
	assert!(error.contains("cannot read"), "{error}");
	assert!(error.contains(&state_path.display().to_string()), "{error}");
	assert_eq!(
		std::fs::read(file(&data_dir)).expect("container file"),
		before
	);
}
