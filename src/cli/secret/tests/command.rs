use super::*;

/// The result and the standard output of one `epistle secret` run.
fn command(
	fx: &Fx,
	action: SecretCli,
	dry_run: bool,
	json: bool,
	stdin: &str,
) -> (Result<ExitCode, ResourceError>, String) {
	let mut out = Vec::new();
	let result = execute_with(
		&fx.config_path(),
		action,
		dry_run,
		json,
		&mut std::io::BufReader::new(stdin.as_bytes()),
		&mut out,
	);
	(result, String::from_utf8(out).expect("utf8"))
}

/// The error and the standard output of a run that must fail.
fn refused(fx: &Fx, action: SecretCli, stdin: &str) -> (String, String) {
	let (result, out) = command(fx, action, false, false, stdin);
	(format!("{:?}", result.expect_err("accepted")), out)
}

#[test]
fn only_a_file_holding_a_sealed_value_is_reported_as_sealed() {
	let fx = Fx::new();
	private(&fx.path("held"), "enc:v1:aGVsZA==\n");

	assert!(holds_sealed(&fx.path("held")));
	assert!(!holds_sealed(&fx.path("dns.token")));
	assert!(!holds_sealed(&fx.path("absent")));
}

#[test]
fn a_token_is_not_stored_in_the_clear_when_the_key_cannot_be_read() {
	let fx = Fx::new();
	let mut config = fx.config();
	config
		.storage
		.as_mut()
		.expect("storage")
		.encryption_key_file = Some(fx.path("gone.key"));

	let error = stored_token(&config, "new-token", false).expect_err("stored");

	assert!(error.contains("cannot read encryption key file"), "{error}");
}

#[test]
fn a_token_given_with_a_line_ending_is_sealed_without_it() {
	let fx = Fx::new();

	let bytes = stored_token(&fx.config(), "new-token\n", false).expect("seal");

	assert_eq!(
		sealed::reveal("the token", bytes).expect("open"),
		"new-token"
	);
}

#[test]
fn a_tenant_key_without_a_storage_key_seals_nothing() {
	let fx = Fx::new();
	let tenant = format!(
		"[[tenant]]\nname = \"acme\"\ndomains = [\"example.org\"]\nencryption_key_file = {:?}\n",
		fx.path("new.key")
	);
	fx.write("hook-value", &fx.path("dns.token"), &tenant);
	let before = fx.text();

	let (error, out) = refused(&fx, SecretCli::Seal { all: true }, "");

	assert!(error.contains("needs a [storage] key"), "{error}");
	assert!(out.is_empty(), "{out}");
	assert_eq!(fx.text(), before);
}

#[test]
fn sealing_everything_without_a_storage_key_writes_nothing() {
	let fx = Fx::new();
	fx.write("hook-value", &fx.path("dns.token"), "");
	let before = (fx.text(), fx.token());

	let (error, out) = refused(&fx, SecretCli::Seal { all: true }, "");

	assert!(
		error.contains("no [storage] key is configured; there is nothing to seal with"),
		"{error}"
	);
	assert!(out.is_empty(), "{out}");
	assert_eq!((fx.text(), fx.token()), before);
}

#[test]
fn one_secret_in_json_is_one_object() {
	let fx = Fx::new();

	let (result, out) = command(
		&fx,
		SecretCli::Seal { all: false },
		false,
		true,
		"typed-secret\n",
	);

	assert_eq!(result.expect("seal"), ExitCode::SUCCESS);
	let object: serde_json::Value = serde_json::from_str(&out).expect("one object");
	assert_eq!(object.as_object().expect("object").len(), 2, "{out}");
	assert_eq!(object["action"], "secret seal");
	let value = object["sealed"].as_str().expect("sealed");
	assert!(value.starts_with("enc:v1:"), "{out}");
	assert!(!out.contains("typed-secret"), "{out}");
}

#[test]
fn an_input_that_cannot_be_a_secret_prints_nothing() {
	let fx = Fx::new();

	let (error, out) = refused(&fx, SecretCli::Seal { all: false }, "");
	assert!(
		error.contains("no secret on stdin: pipe it in as one line"),
		"{error}"
	);
	assert!(out.is_empty(), "{out}");

	let (error, out) = refused(&fx, SecretCli::Seal { all: false }, "${HOME}\n");
	assert!(error.contains("environment reference"), "{error}");
	assert!(out.is_empty(), "{out}");
}

#[test]
fn a_dry_run_of_unseal_names_what_it_would_write_and_writes_nothing() {
	let fx = Fx::new();
	rewrite(&fx.config_path(), Mode::Seal, false).expect("seal");
	let before = (fx.text(), fx.token());

	let (result, out) = command(&fx, SecretCli::Unseal, true, false, "");

	assert_eq!(result.expect("dry run"), ExitCode::SUCCESS);
	assert!(out.contains("would unseal\twebhook.secret\n"), "{out}");
	assert_eq!((fx.text(), fx.token()), before);
}

#[test]
fn unsealing_with_nothing_sealed_says_so() {
	let fx = Fx::new();

	let (result, out) = command(&fx, SecretCli::Unseal, false, false, "");

	assert_eq!(result.expect("unseal"), ExitCode::SUCCESS);
	assert_eq!(out, "nothing to unseal\n");
}

#[test]
fn a_readable_inline_secret_is_named_with_the_command_that_seals_it() {
	let fx = Fx::new();

	let lines = notices(&fx.config());

	let line = "webhook.secret is stored in plaintext although a storage key is configured; \
	            `epistle secret seal` seals it";
	assert!(lines.iter().any(|found| found == line), "{lines:?}");
}

const PREFIXED: &str = "enc:v1:really-the-secret";

#[test]
fn a_new_secret_that_begins_with_the_prefix_is_sealed() {
	let fx = Fx::new();
	let config = fx.config();
	let crypto = MessageCrypto::from_full_config(&config).expect("keys");

	let value = sealed::seal_new(&config, "webhook.secret", PREFIXED, false).expect("seal");
	let token = stored_token(&config, PREFIXED, false).expect("token");

	for written in [value, token] {
		let (plain, _) = sealed::open(&crypto, &written).expect("opens");
		assert_eq!(plain, PREFIXED);
	}
}

#[test]
fn one_secret_from_stdin_that_begins_with_the_prefix_is_sealed() {
	let fx = Fx::new();
	let line = format!("{PREFIXED}\n");

	let (result, out) = command(&fx, SecretCli::Seal { all: false }, false, false, &line);

	assert_eq!(result.expect("seal"), ExitCode::SUCCESS);
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	let (plain, _) = sealed::open(&crypto, out.trim()).expect("opens");
	assert_eq!(plain, PREFIXED);
}

#[test]
fn a_secret_that_begins_with_the_prefix_is_not_stored_in_the_clear() {
	let fx = Fx::new();
	fx.write("hook-value", &fx.path("dns.token"), "");
	let config = fx.config();

	let error = sealed::seal_new(&config, "webhook.secret", PREFIXED, false).expect_err("stored");
	assert!(error.starts_with("webhook.secret: "), "{error}");
	assert!(error.contains("encrypt_at_rest = true"), "{error}");
	assert!(!error.contains("really-the-secret"), "{error}");
	let error = stored_token(&config, PREFIXED, false).expect_err("stored");
	assert!(error.starts_with("the DNS token: "), "{error}");
}

#[test]
fn a_value_that_only_looks_sealed_is_sent_to_the_single_value_command() {
	let fx = Fx::new();
	fx.write(
		"enc:v1:not-an-envelope",
		&fx.path("dns.token"),
		&fx.storage("server.key"),
	);

	let error = rewrite(&fx.config_path(), Mode::Seal, false)
		.expect_err("sealed")
		.to_string();

	assert!(error.contains("`epistle secret seal` "), "{error}");
	assert!(error.contains("seal --all` refuses"), "{error}");
	let reason = sealed::left_in_plaintext(&error);
	assert!(
		!reason.contains("until `epistle secret seal --all`"),
		"{reason}"
	);
	let reason = sealed::left_in_plaintext("the lock is held");
	assert!(
		reason.contains("until `epistle secret seal --all` runs"),
		"{reason}"
	);
}
