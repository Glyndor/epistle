use std::io::{BufReader, Cursor, Read};
use std::os::unix::fs::{PermissionsExt, symlink};

use super::super::shared;
use super::*;
use crate::storage::MessageCrypto;

/// `content` sealed under the key file `key` of `fx`.
fn sealed_under(fx: &Fx, key: &str, content: &str) -> String {
	let storage = crate::config::Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(fx.path(key)),
		..Default::default()
	};
	let crypto = MessageCrypto::from_config(Some(&storage)).expect("key");
	crate::config::sealed::seal(&crypto, content).expect("seal")
}

fn chmod(path: &Path, to: u32) {
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(to)).expect("chmod");
}

#[test]
fn a_readable_sealed_file_is_not_unsealed() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	let sealed = fx.token();
	chmod(&fx.path("dns.token"), 0o644);

	for dry_run in [true, false] {
		let error = rewrite(&fx.config_path(), Mode::Unseal, dry_run).expect_err("refused");
		assert!(error.contains("group/world"), "{error}");
	}
	assert_eq!(fx.token(), sealed);

	chmod(&fx.path("dns.token"), 0o400);
	rewrite(&fx.config_path(), Mode::Unseal, false).expect("unseal");
	assert_eq!(fx.token().trim_end(), "dns-token-value");
}

#[test]
fn a_file_the_database_also_reads_stays_under_every_name() {
	for alias in [false, true] {
		let fx = Fx::new();
		let password = fx.path("dns.token");
		let token = if alias {
			symlink(&password, fx.path("token.link")).expect("link");
			fx.path("token.link")
		} else {
			password.clone()
		};
		let storage = format!(
			"{}[database]\nurl = \"postgres://epistle@db.example/mail\"\n\
			 tls = \"insecure\"\npassword_file = {password:?}\n",
			fx.storage("server.key")
		);
		fx.write("hook-value", &token, &storage);

		let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

		assert_eq!(outcome.changed, ["webhook.secret"], "alias {alias}");
		assert_eq!(fx.token(), "dns-token-value\n", "alias {alias}");
	}
}

#[test]
fn a_file_with_another_hard_link_is_left() {
	let fx = Fx::new();
	std::fs::hard_link(fx.path("dns.token"), fx.path("other")).expect("link");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert!(
		outcome
			.left
			.iter()
			.any(|(_, why)| why.contains("hard links")),
		"{:?}",
		outcome.left
	);
	assert_eq!(fx.token(), "dns-token-value\n");
}

#[test]
fn a_run_waits_for_the_file_and_decides_on_what_it_then_holds() {
	let fx = Fx::new();
	let other = sealed_under(&fx, "new.key", "theirs");
	let held = shared::hold(&fx.path("dns.token")).expect("hold");
	let config = fx.config_path();

	let run = std::thread::spawn(move || rewrite(&config, Mode::Seal, false));
	std::thread::sleep(std::time::Duration::from_millis(300));
	assert!(!run.is_finished(), "the run waits for the holder");
	private(&fx.path("replacement"), &other);
	std::fs::rename(fx.path("replacement"), fx.path("dns.token")).expect("replace");
	drop(held);

	let _ = run.join().expect("no panic");
	assert_eq!(fx.token(), other);
}

#[test]
fn an_oversized_secret_on_input_is_not_read_whole() {
	struct Counting(Cursor<Vec<u8>>, usize);
	impl Read for Counting {
		fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
			let read = self.0.read(buffer)?;
			self.1 += read;
			Ok(read)
		}
	}
	let fx = Fx::new();
	let source = Counting(Cursor::new(vec![b'a'; 1 << 20]), 0);
	let mut input = BufReader::with_capacity(1024, source);
	let mut out = Vec::new();

	let result = execute_with(
		&fx.config_path(),
		SecretCli::Seal { all: false },
		false,
		false,
		&mut input,
		&mut out,
	);

	assert!(result.is_err());
	assert!(out.is_empty());
	let read = input.into_inner().1;
	assert!(read <= 64 * 1024 + 1024, "{read}");
}

#[test]
fn a_secret_that_begins_with_the_prefix_is_sealed_and_then_loads_as_itself() {
	let fx = Fx::new();
	let secret = "enc:v1:really-the-secret";
	fx.write(secret, &fx.path("dns.token"), &fx.storage("server.key"));
	let error = Config::load(&fx.config_path()).expect_err("refused");
	assert!(error.to_string().contains("webhook.secret"), "{error}");
	let mut input = BufReader::new(Cursor::new(format!("{secret}\n")));
	let mut out = Vec::new();

	let code = execute_with(
		&fx.config_path(),
		SecretCli::Seal { all: false },
		false,
		false,
		&mut input,
		&mut out,
	)
	.expect("seal");
	assert_eq!(code, ExitCode::SUCCESS);

	let value = String::from_utf8(out).expect("text");
	fx.write(
		value.trim(),
		&fx.path("dns.token"),
		&fx.storage("server.key"),
	);
	assert_eq!(fx.hook(), secret);
}

#[test]
fn a_run_waiting_for_a_secret_file_leaves_the_configuration_to_writers() {
	let fx = Fx::new();
	let held = shared::hold(&fx.path("dns.token")).expect("hold");
	let config = fx.config_path();
	let run = std::thread::spawn(move || rewrite(&config, Mode::Seal, false));
	std::thread::sleep(std::time::Duration::from_millis(300));

	let began = std::time::Instant::now();
	let writer = crate::cli::service::lock::acquire(&fx.config_path()).expect("lock");
	let waited = began.elapsed();
	assert!(!run.is_finished(), "the run still waits for the file");
	assert!(waited < std::time::Duration::from_secs(1), "{waited:?}");
	let changed = format!("{}# changed\n", fx.text());
	private(&fx.config_path(), &changed);
	drop(writer);
	drop(held);

	let error = run.join().expect("no panic").expect_err("refused");
	assert!(error.contains("config changed"), "{error}");
	assert_eq!(fx.token(), "dns-token-value\n");
	assert_eq!(fx.text(), changed);
}

const LABEL: &str = "dns.token_file (file contents)";

/// A configuration on `new.key`, `server.key` retired, whose DNS token file is
/// in another directory and holds `content`.
fn outside(content: impl Fn(&Fx) -> String) -> (Fx, tempfile::TempDir, PathBuf) {
	let fx = Fx::new();
	let elsewhere = tempfile::tempdir().expect("tempdir");
	let token = elsewhere
		.path()
		.canonicalize()
		.expect("canonical")
		.join("dns.token");
	private(&token, &content(&fx));
	let storage = format!(
		"{}retired_key_files = [{:?}]\n",
		fx.storage("new.key"),
		fx.path("server.key")
	);
	fx.write("hook-value", &token, &storage);
	(fx, elsewhere, token)
}

fn retired(fx: &Fx) -> String {
	sealed_under(fx, "server.key", "dns-token-value")
}

fn read(path: &Path) -> String {
	std::fs::read_to_string(path).expect("token")
}

#[test]
fn a_file_outside_sealed_under_a_retired_key_moves_to_the_current_one() {
	let (fx, _elsewhere, token) = outside(retired);

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert!(outcome.changed.iter().any(|name| name == LABEL));
	assert!(outcome.retired.is_empty(), "{:?}", outcome.retired);
	let current = crate::config::Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(fx.path("new.key")),
		..Default::default()
	};
	let crypto = MessageCrypto::from_config(Some(&current)).expect("key");
	let opened = crate::config::sealed::open(&crypto, read(&token).trim());
	assert_eq!(opened, Some(("dns-token-value".to_string(), false)));
}

#[test]
fn a_plain_file_outside_is_left_and_reported() {
	let (fx, _elsewhere, token) = outside(|_| "dns-token-value\n".into());

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(read(&token), "dns-token-value\n");
	assert!(
		outcome
			.left
			.iter()
			.any(|(name, why)| name == LABEL && why.contains("outside")),
		"{:?}",
		outcome.left
	);
	assert!(outcome.retired.is_empty(), "{:?}", outcome.retired);
}

#[test]
fn a_file_outside_under_the_current_key_has_no_line() {
	let (fx, _elsewhere, token) = outside(|fx| sealed_under(fx, "new.key", "dns-token-value"));
	let before = read(&token);

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(read(&token), before);
	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert!(outcome.left.is_empty(), "{:?}", outcome.left);
	assert!(outcome.retired.is_empty(), "{:?}", outcome.retired);
}

#[test]
fn a_linked_file_under_a_retired_key_is_left_and_the_key_is_asked_for() {
	let (fx, _elsewhere, token) = outside(retired);
	let other = token.with_file_name("other");
	std::fs::hard_link(&token, &other).expect("link");
	let before = read(&token);

	for json in [false, true] {
		let mut out = Vec::new();
		let _ = execute_with(
			&fx.config_path(),
			SecretCli::Seal { all: true },
			false,
			json,
			&mut Cursor::new(Vec::new()),
			&mut out,
		)
		.expect("seal");

		let out = String::from_utf8(out).expect("text");
		assert!(out.contains("hard links"), "{out}");
		let expected = if json {
			"retired_key_needed"
		} else {
			"do not remove a key from [storage] retired_key_files yet"
		};
		let line = out
			.lines()
			.find(|line| line.contains(expected))
			.unwrap_or_else(|| panic!("{out}"));
		assert!(line.contains(LABEL), "{out}");
	}

	assert_eq!(read(&token), before);
	assert_eq!(read(&other), before);
	use std::os::unix::fs::MetadataExt;
	assert_eq!(std::fs::metadata(&other).expect("metadata").nlink(), 2);
}

#[test]
fn a_dry_run_lists_the_file_outside_and_writes_nothing() {
	let (fx, _elsewhere, token) = outside(retired);
	let before = (read(&token), fx.text());

	let outcome = rewrite(&fx.config_path(), Mode::Seal, true).expect("dry run");

	assert!(outcome.changed.iter().any(|name| name == LABEL));
	assert_eq!((read(&token), fx.text()), before);
}

#[test]
fn two_runs_at_once_seal_each_secret_once() {
	for _ in 0..20 {
		let fx = Fx::new();
		let path = fx.config_path();
		let results = std::thread::scope(|scope| {
			let runs = [(), ()].map(|()| scope.spawn(|| rewrite(&path, Mode::Seal, false)));
			runs.map(|run| run.join().expect("run"))
		});

		let mut changed = Vec::new();
		for result in results {
			match result {
				Ok(outcome) => changed.extend(outcome.changed),
				Err(error) => assert!(error.contains("config changed"), "{error}"),
			}
		}
		let mut once = changed.clone();
		once.sort_unstable();
		once.dedup();
		assert_eq!(once.len(), changed.len(), "{changed:?}");

		// A run that was refused is finished by the next one.
		rewrite(&path, Mode::Seal, false).expect("seal");
		assert!(fx.token().starts_with("enc:v1:"), "{}", fx.token());
		assert!(!fx.text().contains("hook-value"), "{}", fx.text());
		assert_eq!(fx.hook(), "hook-value");
		assert_eq!(
			crate::config::sealed::reveal("the token", fx.token()).expect("opens"),
			"dns-token-value"
		);
	}
}
