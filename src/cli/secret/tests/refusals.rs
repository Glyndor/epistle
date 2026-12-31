//! What a run refuses or leaves, and how one cut short is finished.

use super::super::rewrite::BEFORE_RENAME;
use super::*;

/// The bytes of every file a run could write.
fn files(fx: &Fx) -> Vec<String> {
	[
		"mail.toml",
		"server.key",
		"new.key",
		"tenant.key",
		"dns.token",
	]
	.iter()
	.map(|name| std::fs::read_to_string(fx.path(name)).expect("read"))
	.collect()
}

/// `target` written relative to the working directory.
fn relative(target: &Path) -> PathBuf {
	let here = std::env::current_dir()
		.and_then(|dir| dir.canonicalize())
		.expect("cwd");
	let up: PathBuf = here.components().skip(1).map(|_| "..").collect();
	up.join(target.strip_prefix("/").expect("absolute"))
}

#[test]
fn sealing_refuses_protected_file_aliases() {
	let protected = [
		("server.key", "the storage key"),
		("new.key", "a retired storage key"),
		("tenant.key", "a tenant key"),
		("mail.toml", "the configuration file"),
	];
	for (name, role) in protected {
		for alias in ["direct", "relative", "symlink", "hard link"] {
			let fx = Fx::new();
			private(
				&fx.path("tenant.key"),
				&crate::storage::generate_key_base64().expect("csprng"),
			);
			let storage = format!(
				"{}retired_key_files = [{:?}]\n\
				 [[tenant]]\nname = \"acme\"\ndomains = [\"example.org\"]\n\
				 encryption_key_file = {:?}\n",
				fx.storage("server.key"),
				fx.path("new.key"),
				fx.path("tenant.key")
			);
			let target = fx.path(name);
			let named = match alias {
				"direct" => target,
				"relative" => relative(&target),
				"symlink" => {
					let link = fx.path("link");
					std::os::unix::fs::symlink(&target, &link).expect("symlink");
					link
				}
				_ => {
					let link = fx.path("link");
					std::fs::hard_link(&target, &link).expect("link");
					link
				}
			};
			// Rewritten in place, so a hard link keeps naming the same file.
			fx.write("hook-value", &named, &storage);
			let before = files(&fx);

			for (mode, dry_run) in [
				(Mode::Seal, true),
				(Mode::Seal, false),
				(Mode::Unseal, true),
				(Mode::Unseal, false),
			] {
				let error = rewrite(&fx.config_path(), mode, dry_run).expect_err(alias);
				assert!(
					error.starts_with(&format!("dns.token_file names {role},")),
					"{name} {alias}: {error}"
				);
				assert_eq!(files(&fx), before, "{name} {alias}");
			}
		}
	}
}

#[cfg(target_os = "linux")]
#[test]
fn unsealing_refuses_inherited_access_lists() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	let before = (fx.text(), fx.token());
	if !crate::storage::access_list::grant_a_user_by_default(&fx.path("")) {
		return;
	}

	let error = rewrite(&fx.config_path(), Mode::Unseal, false).expect_err("written");

	// The parent of a file, so the directory is written as the message writes it.
	let token = fx.path("dns.token");
	let directory = token.parent().expect("directory");
	let remedy = format!("setfacl -k {}", directory.display());
	assert!(error.contains("default access list"), "{error}");
	assert!(error.contains(&remedy), "{error}");
	assert!(!error.contains(".service."), "{error}");
	assert_eq!((fx.text(), fx.token()), before);
	let staged = std::fs::read_dir(fx.path(""))
		.expect("directory")
		.filter_map(Result::ok)
		.filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
		.count();
	assert_eq!(staged, 0);
}

/// The staged copies in the directory of `fx`.
fn staged_copies(fx: &Fx) -> usize {
	std::fs::read_dir(fx.path(""))
		.expect("directory")
		.filter_map(Result::ok)
		.filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
		.count()
}

#[test]
fn a_secret_file_removed_while_it_is_sealed_is_not_made_again() {
	let fx = Fx::new();
	BEFORE_RENAME.set(Some(|path| {
		std::fs::remove_file(path).expect("remove");
	}));

	let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err("made again");

	assert!(error.contains("changed while editing"), "{error}");
	assert!(!fx.path("dns.token").exists());
	assert_eq!(staged_copies(&fx), 0);
}

#[test]
fn a_token_stored_while_its_file_is_sealed_survives() {
	let fx = Fx::new();
	BEFORE_RENAME.set(Some(|path| {
		crate::storage::write_secret(path, b"new-token\n").expect("store");
	}));

	let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err("written over");

	assert!(error.contains("changed while editing"), "{error}");
	assert_eq!(fx.token(), "new-token\n");
	assert_eq!(staged_copies(&fx), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn a_default_access_list_made_during_the_run_stops_the_rename() {
	let fx = Fx::new();
	std::fs::create_dir(fx.path("probe")).expect("probe");
	if !crate::storage::access_list::grant_a_user_by_default(&fx.path("probe")) {
		return;
	}
	let before = (fx.token(), mode(&fx.path("dns.token")));
	BEFORE_RENAME.set(Some(|path| {
		let directory = path.parent().expect("directory");
		assert!(crate::storage::access_list::grant_a_user_by_default(
			directory
		));
	}));

	let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err("written");

	assert!(error.contains("default access list"), "{error}");
	assert_eq!((fx.token(), mode(&fx.path("dns.token"))), before);
	assert_eq!(staged_copies(&fx), 0);
}

#[test]
fn a_database_password_sealed_by_a_retired_key_is_left() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "database-value").expect("seal");
	private(&fx.path("db.password"), &held);
	let storage = format!(
		"{}retired_key_files = [{:?}]\n\
		 [database]\nurl = \"postgres://epistle@localhost/epistle\"\ntls = \"insecure\"\npassword_file = {:?}\n",
		fx.storage("new.key"),
		fx.path("server.key"),
		fx.path("db.password")
	);
	fx.write("hook-value", &fx.path("dns.token"), &storage);

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(
		outcome.left,
		[(
			"database.password_file (file contents)".to_string(),
			"the database server reads the same file"
		)]
	);
	assert_eq!(outcome.retired, ["database.password_file (file contents)"]);
	assert_eq!(
		std::fs::read_to_string(fx.path("db.password")).expect("password"),
		held
	);
}

#[test]
fn a_sealed_secret_file_reads_the_same_with_a_line_ending() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	let held = fx.token();
	// Loading the configuration gives the readers of files their keys.
	fx.config();

	for ending in ["", "\n", "\r\n", " \n\n"] {
		private(&fx.path("dns.token"), &format!("{held}{ending}"));
		let token =
			crate::dns::provider::ScopedSecret::from_file("example.org", &fx.path("dns.token"))
				.expect("token");
		assert_eq!(token.token(), "dns-token-value", "{ending:?}");
		let password = crate::db::read_password_file_contents(&fx.path("dns.token"));
		assert_eq!(password.expect("password"), "dns-token-value", "{ending:?}");
	}
}

#[test]
fn a_fifo_named_as_a_secret_file_ends_the_run_at_once() {
	let fx = Fx::new();
	let fifo = fx.path("fifo");
	let made = std::process::Command::new("mkfifo")
		.arg(&fifo)
		.status()
		.expect("mkfifo");
	assert!(made.success());
	fx.write("hook-value", &fifo, &fx.storage("server.key"));

	let (done, result) = std::sync::mpsc::channel();
	let path = fx.config_path();
	std::thread::spawn(move || {
		let sealed = rewrite(&path, Mode::Seal, false).map(|outcome| outcome.left);
		let unsealed = rewrite(&path, Mode::Unseal, false).map(|outcome| outcome.changed);
		done.send((sealed, unsealed))
	});
	let (sealed, unsealed) = result
		.recv_timeout(std::time::Duration::from_secs(30))
		.expect("the run waits on the fifo");

	assert_eq!(
		sealed.expect("seal"),
		[(
			"dns.token_file (file contents)".to_string(),
			"the file cannot be read"
		)]
	);
	let error = unsealed.expect_err("unsealed");
	assert!(error.contains("not a regular file"), "{error}");
}

#[test]
fn a_run_cut_short_is_finished_by_the_next() {
	let fx = Fx::new();
	// Where a run that dies after the secret file and before the
	// configuration leaves the two.
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "dns-token-value").expect("seal");
	private(&fx.path("dns.token"), &held);
	assert_eq!(fx.hook(), "hook-value");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert_eq!(fx.token(), held);
	assert_eq!(fx.hook(), "hook-value");

	// The same point of the way back: the file in the clear, the
	// configuration still sealed.
	private(&fx.path("dns.token"), "dns-token-value");
	let outcome = rewrite(&fx.config_path(), Mode::Unseal, false).expect("unseal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert_eq!(fx.token(), "dns-token-value");
	assert_eq!(fx.hook(), "hook-value");
}

#[test]
fn a_sealed_credential_behind_a_reference_stays_from_the_certificates_container() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "referenced-token").expect("seal");
	token_through_a_reference(&fx, &held, &fx.storage("server.key"));

	let error = crate::cli::init::certs_config::write(&fx.path("data"), &fx.config_path())
		.expect_err("written");

	assert!(error.starts_with("dns.token_file is sealed"), "{error}");
}

/// The configuration of `fx` with a database whose URL is `url`.
fn with_database(fx: &Fx, url: &str) {
	let storage = format!(
		"{}[database]\nurl = \"{url}\"\ntls = \"insecure\"\n",
		fx.storage("server.key")
	);
	fx.write("hook-value", &fx.path("dns.token"), &storage);
}

#[test]
fn sealing_takes_a_database_url_with_a_password_wherever_the_driver_reads_it() {
	for url in [
		"postgres://epistle:s3cret@db.internal/mail",
		"postgres://epistle@db.internal/mail?password=s3cret",
	] {
		let fx = Fx::new();
		with_database(&fx, url);
		assert!(
			fx.config()
				.sealing
				.plain
				.iter()
				.any(|name| name == "database.url"),
			"{url}"
		);

		let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

		assert!(
			outcome.changed.iter().any(|name| name == "database.url"),
			"{:?}",
			outcome.changed
		);
		assert!(!fx.text().contains("s3cret"), "{}", fx.text());
		let config = fx.config();
		assert!(
			config
				.sealing
				.sealed
				.iter()
				.any(|name| name == "database.url")
		);
		assert!(
			config.sealing.plain.is_empty(),
			"{:?}",
			config.sealing.plain
		);
		assert_eq!(config.database.expect("database").url, url);
	}
}

#[test]
fn a_sealed_inline_dns_token_keeps_the_certificates_configuration_unwritten() {
	let fx = Fx::new();
	private(
		&fx.config_path(),
		&dns_config(&fx, &[("example.org", "enc:v1:anything")]),
	);

	let error = crate::cli::init::certs_config::write(&fx.path("data"), &fx.config_path())
		.expect_err("written");

	assert!(error.starts_with("dns[0].token is sealed"), "{error}");
	assert!(error.contains("no storage key"), "{error}");
	assert!(!crate::cli::init::certs_config::file(&fx.path("data")).exists());
}

#[test]
fn the_certificates_configuration_is_written_when_only_the_webhook_is_sealed() {
	let fx = Fx::new();
	fx.split();
	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	assert_eq!(outcome.changed, ["webhook.secret"]);

	crate::cli::init::certs_config::write(&fx.path("data"), &fx.config_path()).expect("write");

	assert!(crate::cli::init::certs_config::file(&fx.path("data")).exists());
}

#[test]
fn sealing_leaves_a_sealed_file_named_through_a_reference_as_it_is() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "referenced-token").expect("seal");
	let token = token_through_a_reference(&fx, &held, &fx.storage("server.key"));

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(std::fs::read_to_string(token).expect("token"), held);
	assert_eq!(
		outcome.left,
		[(
			"dns.token_file (file contents)".to_string(),
			"it refers to an environment variable"
		)]
	);
}

#[test]
fn a_compose_file_that_does_not_parse_keeps_the_dns_token_unsealed() {
	let fx = Fx::new();
	fx.split();
	let compose = crate::cli::init::compose_file_path(&fx.path("data"));
	std::fs::write(compose, r#"{"services":"#).expect("compose");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(fx.token(), "dns-token-value\n");
	assert_eq!(
		outcome.left,
		[(
			"dns.token_file (file contents)".to_string(),
			"the certificates container reads it and has no storage key"
		)]
	);
}

#[test]
fn an_unreadable_secret_file_keeps_the_retired_key_asked_for() {
	let fx = Fx::new();
	let storage = format!(
		"{}retired_key_files = [{:?}]\n",
		fx.storage("server.key"),
		fx.path("new.key")
	);
	fx.write("hook-value", &fx.path("dns.token"), &storage);
	std::fs::remove_file(fx.path("dns.token")).expect("remove");
	std::fs::create_dir(fx.path("dns.token")).expect("directory");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.retired, ["dns.token_file (file contents)"]);
}

#[test]
fn a_token_file_that_is_not_there_does_not_stop_the_rest() {
	let fx = Fx::new();
	std::fs::remove_file(fx.path("dns.token")).expect("remove");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert!(outcome.left.is_empty(), "{:?}", outcome.left);
	assert!(!fx.text().contains("hook-value"), "{}", fx.text());
}

#[test]
fn a_webhook_secret_in_an_inline_table_is_sealed() {
	let fx = Fx::new();
	private(
		&fx.config_path(),
		&format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
			 webhook = {{ url = \"https://hooks.example/in\", secret = \"inline-secret\" }}\n{}",
			fx.path("data"),
			fx.storage("server.key")
		),
	);

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert!(!fx.text().contains("inline-secret"), "{}", fx.text());
	assert_eq!(fx.hook(), "inline-secret");
}

#[test]
fn a_dry_run_without_all_is_refused_before_anything_is_printed() {
	let fx = Fx::new();
	let mut out = Vec::new();

	let result = execute_with(
		&fx.config_path(),
		SecretCli::Seal { all: false },
		true,
		false,
		&mut std::io::BufReader::new("typed-secret\n".as_bytes()),
		&mut out,
	);

	assert!(
		matches!(&result, Err(ResourceError::Refusal(why)) if why == "--dry-run goes with --all")
	);
	assert!(out.is_empty());
}

#[test]
fn init_seals_nothing_without_encryption_at_rest() {
	let fx = Fx::new();
	let storage = fx.storage("server.key").replace("= true", "= false");
	fx.write("hook-value", &fx.path("dns.token"), &storage);
	let before = fx.text();

	super::super::rewrite::seal_written(&fx.config_path(), Some(&before)).expect("same");
	super::super::rewrite::seal_written(&fx.config_path(), None).expect("new");

	assert_eq!(fx.text(), before);
}

#[test]
fn a_stored_dns_token_stays_readable_for_the_certificates_container() {
	let fx = Fx::new();
	fx.split();
	for was_sealed in [false, true] {
		let bytes = stored_token(&fx.config(), "new-token", was_sealed).expect("token");
		assert_eq!(bytes, "new-token");
	}
}

#[test]
fn a_token_replacing_a_sealed_one_is_sealed_with_encryption_off() {
	let fx = Fx::new();
	let storage = fx.storage("server.key").replace("= true", "= false");
	fx.write("hook-value", &fx.path("dns.token"), &storage);

	let bytes = stored_token(&fx.config(), "new-token", true).expect("seal");

	assert!(bytes.starts_with("enc:v1:"), "{bytes}");
	assert_eq!(
		sealed::reveal("the token", bytes).expect("open"),
		"new-token"
	);
}

#[test]
fn a_secret_setting_that_reaches_the_storage_key_through_a_reference_is_refused() {
	let fx = Fx::new();
	// Cargo sets the variable for the tests it runs.
	let name = std::env::var("CARGO_PKG_NAME").expect("cargo");
	let key = fx.path(&format!("{name}.key"));
	std::fs::copy(fx.path("server.key"), &key).expect("key");
	fx.write(
		"hook-value",
		&fx.path("${CARGO_PKG_NAME}.key"),
		&fx.storage(&format!("{name}.key")),
	);
	let before = (fx.text(), std::fs::read(&key).expect("key"));

	for mode in [Mode::Seal, Mode::Unseal] {
		let error = rewrite(&fx.config_path(), mode, false).expect_err("refused");
		assert!(error.contains("names the storage key"), "{error}");
	}

	assert_eq!((fx.text(), std::fs::read(&key).expect("key")), before);
}
