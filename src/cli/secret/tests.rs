use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::rewrite::{Mode, rewrite};
use super::*;

mod command;
mod guards;
mod leftovers;
mod refusals;
mod sharing;

fn private(path: &Path, content: &str) {
	use std::os::unix::fs::PermissionsExt;
	std::fs::write(path, content).expect("write");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn mode(path: &Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	std::fs::metadata(path)
		.expect("metadata")
		.permissions()
		.mode()
		& 0o777
}

/// A configuration directory with a storage key and a DNS token file.
struct Fx {
	dir: tempfile::TempDir,
}

impl Fx {
	fn new() -> Self {
		let fx = Fx {
			dir: tempfile::tempdir().expect("tempdir"),
		};
		std::fs::create_dir_all(fx.path("data")).expect("data");
		for name in ["server.key", "new.key"] {
			private(
				&fx.path(name),
				&crate::storage::generate_key_base64().expect("csprng"),
			);
		}
		private(&fx.path("dns.token"), "dns-token-value\n");
		fx.write(
			"hook-value",
			&fx.path("dns.token"),
			&fx.storage("server.key"),
		);
		fx
	}

	fn path(&self, name: &str) -> PathBuf {
		self.dir
			.path()
			.canonicalize()
			.expect("canonical")
			.join(name)
	}

	fn config_path(&self) -> PathBuf {
		self.path("mail.toml")
	}

	fn storage(&self, key: &str) -> String {
		format!(
			"[storage]\nencrypt_at_rest = true\nencryption_key_file = {:?}\n",
			self.path(key)
		)
	}

	fn write(&self, hook: &str, token_file: &Path, storage: &str) {
		private(
			&self.config_path(),
			&format!(
				"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
				 domains = [\"example.org\"]\n{storage}\
				 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{hook}\" # hook\n\
				 [dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\ntoken_file = {token_file:?}\n",
				self.path("data")
			),
		);
	}

	fn text(&self) -> String {
		std::fs::read_to_string(self.config_path()).expect("config")
	}

	fn token(&self) -> String {
		std::fs::read_to_string(self.path("dns.token")).expect("token")
	}

	fn config(&self) -> Config {
		Config::load(&self.config_path()).expect("valid config")
	}

	fn hook(&self) -> String {
		self.config()
			.webhook
			.and_then(|webhook| webhook.secret)
			.expect("secret")
	}

	fn split(&self) {
		let compose = crate::cli::init::compose_file_path(&self.path("data"));
		std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose dir");
		std::fs::write(&compose, r#"{"services":{"mail":{},"certs":{}}}"#).expect("compose");
	}
}

#[test]
fn sealing_everything_and_taking_it_off_again_keeps_the_secrets_and_modes() {
	use std::os::unix::fs::PermissionsExt;
	let fx = Fx::new();
	std::fs::set_permissions(fx.path("dns.token"), std::fs::Permissions::from_mode(0o400))
		.expect("chmod");

	let sealed = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	assert_eq!(
		sealed.changed,
		["webhook.secret", "dns.token_file (file contents)"]
	);
	assert!(!fx.text().contains("hook-value"), "{}", fx.text());
	assert!(fx.text().contains("# hook"), "{}", fx.text());
	assert!(fx.token().starts_with("enc:v1:"), "{}", fx.token());
	assert_eq!(mode(&fx.path("dns.token")), 0o400);
	assert_eq!(mode(&fx.config_path()), 0o600);
	assert_eq!(fx.hook(), "hook-value");

	let unsealed = rewrite(&fx.config_path(), Mode::Unseal, false).expect("unseal");
	assert_eq!(unsealed.changed, sealed.changed);
	assert!(
		fx.text().contains("secret = \"hook-value\""),
		"{}",
		fx.text()
	);
	assert_eq!(fx.token(), "dns-token-value");
}

#[cfg(target_os = "linux")]
#[test]
fn a_secret_file_with_an_access_list_is_not_rewritten() {
	let fx = Fx::new();
	if !crate::storage::access_list::grant_a_user(&fx.path("dns.token")) {
		return;
	}

	let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err("rewritten");

	assert!(error.contains("access list"), "{error}");
	assert!(error.contains("dns.token has an extended"), "{error}");
	assert!(!error.contains(".service."), "{error}");
	assert_eq!(fx.token(), "dns-token-value\n");
	assert!(
		crate::storage::access_list::refuse(&fx.path("dns.token")).is_err(),
		"the list is gone"
	);
}

#[test]
fn a_dry_run_writes_nothing() {
	let fx = Fx::new();
	let before = (fx.text(), fx.token());
	let outcome = rewrite(&fx.config_path(), Mode::Seal, true).expect("dry run");
	assert_eq!(outcome.changed.len(), 2);
	assert_eq!((fx.text(), fx.token()), before);
}

#[test]
fn references_and_files_outside_the_directory_are_left_and_listed() {
	let fx = Fx::new();
	let outside = tempfile::tempdir().expect("outside");
	let token = outside.path().join("token");
	private(&token, "outside-token");
	fx.write("${HOME}", &token, &fx.storage("server.key"));

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert!(outcome.changed.is_empty(), "{:?}", outcome.changed);
	let left: Vec<&str> = outcome.left.iter().map(|(name, _)| name.as_str()).collect();
	assert_eq!(left, ["webhook.secret", "dns.token_file (file contents)"]);
	assert!(fx.text().contains("${HOME}"));
	assert_eq!(
		std::fs::read_to_string(&token).expect("token"),
		"outside-token"
	);
}

/// Name the token file of `fx` through a `${VAR}` reference, holding
/// `content`, under `storage`.
fn token_through_a_reference(fx: &Fx, content: &str, storage: &str) -> PathBuf {
	// Cargo sets the variable for the tests it runs.
	let token = fx.path(&std::env::var("CARGO_PKG_NAME").expect("cargo"));
	private(&token, content);
	fx.write("hook-value", &fx.path("${CARGO_PKG_NAME}"), storage);
	token
}

#[test]
fn unsealing_follows_a_file_named_through_a_reference() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "referenced-token").expect("seal");
	let token = token_through_a_reference(&fx, &held, &fx.storage("server.key"));

	let outcome = rewrite(&fx.config_path(), Mode::Unseal, false).expect("unseal");

	assert_eq!(outcome.changed, ["dns.token_file (file contents)"]);
	assert_eq!(
		std::fs::read_to_string(&token).expect("token"),
		"referenced-token"
	);
}

#[test]
fn unsealing_a_file_holding_a_reference_text_writes_it_back_verbatim() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "${HOME}-token").expect("seal");
	private(&fx.path("dns.token"), &held);

	let outcome = rewrite(&fx.config_path(), Mode::Unseal, false).expect("unseal");

	assert_eq!(outcome.changed, ["dns.token_file (file contents)"]);
	assert_eq!(fx.token(), "${HOME}-token");
}

#[test]
fn the_certificates_container_keeps_its_credential_unsealed() {
	let fx = Fx::new();
	fx.split();

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert_eq!(fx.token(), "dns-token-value\n");
	let lines = notices(&fx.config());
	assert!(
		lines
			.iter()
			.any(|line| line.contains("dns.token_file") && line.contains("stays unsealed")),
		"{lines:?}"
	);
}

#[test]
fn the_certificates_configuration_is_not_written_over_a_sealed_credential() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	let error = crate::cli::init::certs_config::write(&fx.path("data"), &fx.config_path())
		.expect_err("refused");

	assert!(error.contains("dns.token_file"), "{error}");
}

#[test]
fn a_readable_secret_beside_a_key_is_named_and_not_shown() {
	let fx = Fx::new();
	let lines = notices(&fx.config()).join("\n");
	assert!(lines.contains("webhook.secret"), "{lines}");
	assert!(lines.contains("dns.token_file"), "{lines}");
	assert!(!lines.contains("hook-value"), "{lines}");
	assert!(!lines.contains("dns-token-value"), "{lines}");
}

#[test]
fn sealing_moves_what_a_retired_key_sealed_to_the_current_one() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	let sealed_text = fx.text();
	let rotated = format!(
		"{}retired_key_files = [{:?}]\n",
		fx.storage("new.key"),
		fx.path("server.key")
	);
	let start = sealed_text.find("[storage]").expect("storage");
	let end = sealed_text.find("[webhook]").expect("webhook");
	private(
		&fx.config_path(),
		&format!("{}{rotated}{}", &sealed_text[..start], &sealed_text[end..]),
	);

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("reseal");

	assert_eq!(outcome.changed.len(), 2, "{:?}", outcome.changed);
	private(
		&fx.config_path(),
		&fx.text().replace(
			&format!("retired_key_files = [{:?}]\n", fx.path("server.key")),
			"",
		),
	);
	assert_eq!(fx.hook(), "hook-value");
}

#[test]
fn config_check_names_the_setting_another_key_sealed() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	private(
		&fx.config_path(),
		&fx.text().replace("server.key", "new.key"),
	);
	let (mut out, mut err) = (Vec::new(), Vec::new());

	let code = crate::cli::config::check::run(&fx.config_path(), false, &mut out, &mut err);

	let err = String::from_utf8(err).expect("utf8");
	assert_eq!(code, ExitCode::FAILURE);
	assert!(err.contains("webhook.secret"), "{err}");
	assert!(err.contains("dns.token_file"), "{err}");
	assert!(!err.contains("hook-value"), "{err}");
}

#[test]
fn init_seals_what_it_wrote_and_leaves_what_was_readable_before() {
	let fx = Fx::new();
	let before = fx.text();
	seal_written(&fx.config_path(), Some(&before)).expect("unchanged");
	assert_eq!(fx.text(), before);

	seal_written(&fx.config_path(), None).expect("new");
	assert!(!fx.text().contains("hook-value"), "{}", fx.text());
	assert_eq!(fx.token(), "dns-token-value\n", "files are not rewritten");
}

#[test]
fn a_stored_dns_token_is_sealed_when_the_configuration_seals() {
	let fx = Fx::new();
	let bytes = stored_token(&fx.config(), "new-token", false).expect("seal");
	assert!(bytes.starts_with("enc:v1:"), "{bytes}");
	assert_eq!(
		sealed::reveal("the token", bytes).expect("open"),
		"new-token"
	);
}

#[test]
fn sealing_without_a_storage_key_is_refused() {
	let fx = Fx::new();
	fx.write("hook-value", &fx.path("dns.token"), "");
	let mut out = Vec::new();

	let result = execute_with(
		&fx.config_path(),
		SecretCli::Seal { all: false },
		false,
		false,
		&mut std::io::BufReader::new("s\n".as_bytes()),
		&mut out,
	);

	assert!(result.is_err());
	assert!(out.is_empty());
}

#[test]
fn one_secret_from_stdin_prints_its_sealed_form() {
	let fx = Fx::new();
	let mut out = Vec::new();

	assert_eq!(
		execute_with(
			&fx.config_path(),
			SecretCli::Seal { all: false },
			false,
			false,
			&mut std::io::BufReader::new("typed-secret\n".as_bytes()),
			&mut out,
		)
		.expect("seal"),
		ExitCode::SUCCESS
	);

	let printed = String::from_utf8(out).expect("utf8");
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	assert_eq!(
		sealed::open(&crypto, printed.trim()),
		Some(("typed-secret".to_string(), false))
	);
}

/// A configuration with encryption at rest and the given DNS tokens, one
/// `[[dns]]` table per zone.
fn dns_config(fx: &Fx, tokens: &[(&str, &str)]) -> String {
	let mut text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n{}",
		fx.path("data"),
		fx.storage("server.key")
	);
	for (zone, token) in tokens {
		text.push_str(&format!(
			"[[dns]]\nprovider = \"cloudflare\"\nzone = \"{zone}\"\ntoken = \"{token}\"\n"
		));
	}
	text
}

fn dns_tokens(text: &str) -> Vec<String> {
	let value: toml::Value = toml::from_str(text).expect("parse");
	value["dns"]
		.as_array()
		.expect("dns tables")
		.iter()
		.map(|table| table["token"].as_str().expect("token").to_string())
		.collect()
}

#[test]
fn a_new_value_in_a_slot_that_was_in_the_clear_is_sealed() {
	let fx = Fx::new();
	let before = dns_config(&fx, &[("example.org", "old-token-value")]);
	let after = dns_config(&fx, &[("example.org", "new-token-value")]);
	private(&fx.config_path(), &after);

	seal_written(&fx.config_path(), Some(&before)).expect("seal");

	let text = fx.text();
	assert!(
		!text.contains("new-token-value"),
		"the new token is in the clear: {text}"
	);
	assert!(
		crate::config::sealed::is_sealed(&dns_tokens(&text)[0]),
		"{text}"
	);
}

#[test]
fn a_place_that_moved_to_a_new_value_is_sealed_even_when_the_value_was_in_the_clear() {
	let fx = Fx::new();
	let before = dns_config(
		&fx,
		&[
			("example.org", "old-token-a"),
			("example.net", "old-token-b"),
		],
	);
	let after = dns_config(&fx, &[("example.net", "old-token-b")]);
	private(&fx.config_path(), &after);

	seal_written(&fx.config_path(), Some(&before)).expect("seal");

	let text = fx.text();
	assert!(
		!text.contains("old-token-b"),
		"a value now at a new place is in the clear: {text}"
	);
	assert!(
		crate::config::sealed::is_sealed(&dns_tokens(&text)[0]),
		"{text}"
	);
}

#[test]
fn a_value_left_in_the_clear_by_the_operator_stays_as_it_was() {
	let fx = Fx::new();
	let before = dns_config(&fx, &[("example.org", "kept-token-value")]);
	private(&fx.config_path(), &before);

	seal_written(&fx.config_path(), Some(&before)).expect("seal");

	assert_eq!(dns_tokens(&fx.text()), ["kept-token-value"]);
}

#[test]
fn a_new_place_with_the_same_value_as_a_plain_place_is_sealed() {
	let fx = Fx::new();
	let before = dns_config(&fx, &[("example.org", "shared-token-value")]);
	let after = dns_config(
		&fx,
		&[
			("example.org", "shared-token-value"),
			("example.net", "shared-token-value"),
		],
	);
	private(&fx.config_path(), &after);

	seal_written(&fx.config_path(), Some(&before)).expect("seal");

	let tokens = dns_tokens(&fx.text());
	assert_eq!(
		tokens[0], "shared-token-value",
		"the place kept by the operator changed"
	);
	assert!(
		crate::config::sealed::is_sealed(&tokens[1]),
		"the new place is in the clear"
	);
}

#[test]
fn unsealing_an_inline_value_that_reads_as_a_reference_is_refused() {
	let fx = Fx::new();
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&crypto, "${HOME}-token").expect("seal");
	fx.write(&held, &fx.path("dns.token"), &fx.storage("server.key"));
	let before = fx.text();

	assert!(
		rewrite(&fx.config_path(), Mode::Unseal, false).is_err(),
		"an inline value that would be read back as a reference must be refused"
	);
	assert_eq!(fx.text(), before, "the file must be unchanged");
}

#[test]
fn sealing_leaves_an_unreadable_secret_file_and_seals_the_rest() {
	let fx = Fx::new();
	// A directory in its place cannot be read, by root either.
	std::fs::remove_file(fx.path("dns.token")).expect("remove");
	std::fs::create_dir(fx.path("dns.token")).expect("directory");

	let outcome = rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");

	assert_eq!(outcome.changed, ["webhook.secret"]);
	assert!(
		outcome
			.left
			.iter()
			.any(|(name, why)| name == "dns.token_file (file contents)"
				&& *why == "the file cannot be read"),
		"{:?}",
		outcome.left
	);
}

#[test]
fn a_value_no_key_opens_leaves_the_secret_file_it_names_readable() {
	let fx = Fx::new();
	let token = fx.path("dns.token");
	fx.write("placeholder", &token, &fx.storage("new.key"));
	let other = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let held = sealed::seal(&other, "hook-value").expect("seal");
	// The token is sealed while the configuration still loads.
	fx.write("placeholder", &token, &fx.storage("server.key"));
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let sealed_token = sealed::seal(&crypto, "dns-token-value").expect("seal");
	private(&token, &sealed_token);
	fx.write(&held, &token, &fx.storage("server.key"));
	let before = fx.text();

	let Err(error) = rewrite(&fx.config_path(), Mode::Unseal, false) else {
		panic!("a value no key opens was accepted");
	};

	assert!(error.contains("cannot be opened"), "{error}");
	assert_eq!(
		std::fs::read_to_string(&token).expect("token"),
		sealed_token
	);
	assert_eq!(fx.text(), before);
}
