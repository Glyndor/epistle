use super::base::{RULES, no_restart, parse};
use super::*;
use crate::cli::resource::test_config;

struct Run {
	result: Result<ExitCode, super::super::super::resource::ResourceError>,
	out: String,
	status: String,
	after: String,
	before: String,
}

fn run(args: &[&str], stdin: &str, dry_run: bool) -> Run {
	let (_dir, file) = test_config(RULES);
	let before = std::fs::read_to_string(file.path()).unwrap();
	let mut out = Vec::new();
	let mut status = Vec::new();
	let result = execute_with(
		file.path(),
		parse(args),
		dry_run,
		false,
		&mut std::io::BufReader::new(stdin.as_bytes()),
		&mut out,
		&mut status,
		no_restart,
	);
	Run {
		result,
		out: String::from_utf8(out).unwrap(),
		status: String::from_utf8(status).unwrap(),
		after: std::fs::read_to_string(file.path()).unwrap(),
		before,
	}
}

#[test]
fn add_writes_a_new_domain_relay_with_auth_from_stdin() {
	let run = run(
		&[
			"add",
			"--domain",
			"Example.NET",
			"--host",
			"relay.example.net",
			"--starttls",
			"--username",
			"mailer",
			"--password-stdin",
			"--socks-proxy",
			"127.0.0.1:1080",
		],
		"s3cret-pass\r\n",
		false,
	);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		run.after,
		format!(
			"{}\n[[transport]]\ndomain = \"example.net\"\nkind = \"relay\"\nhost = \"relay.example.net\"\nport = 587\nstarttls = true\nusername = \"mailer\"\npassword = \"s3cret-pass\"\nsocks_proxy = \"127.0.0.1:1080\"\n",
			run.before
		),
		"the new rule must be appended with a lowercase domain, the STARTTLS default port and the stored password"
	);
	assert_eq!(run.status, "relay saved\nThe server must be restarted.\n");
	assert!(
		!run.out.contains("s3cret-pass") && !run.status.contains("s3cret-pass"),
		"the password must never be echoed"
	);
}

#[test]
fn add_updates_the_default_route_in_place_and_keeps_its_comments() {
	let run = run(
		&[
			"add",
			"--host",
			"other.example.net",
			"--port",
			"2525",
			"--starttls",
			"--username",
			"u",
		],
		"",
		false,
	);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		run.after,
		run.before
			.replace("host = 'smtp.example.net'", "host = \"other.example.net\"")
			.replace("port  =  587 # submission", "port  =  2525 # submission"),
		"only the changed values may differ; the stored password is reused when the user is unchanged"
	);
}

#[test]
fn add_without_auth_drops_stale_credentials() {
	let run = run(&["add", "--host", "smtp.example.net"], "", false);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		run.after,
		run.before
			.replace("port  =  587 # submission", "port  =  25 # submission")
			.replace("starttls = true\n", "")
			.replace("username = 'u' # who\npassword = 'p-secret'\n", "")
			+ "# who\n",
		"plain relay must clear starttls and the credentials but keep their comments"
	);
}

#[test]
fn remove_deletes_only_the_relay_rule_and_keeps_its_comments() {
	let run = run(&["remove"], "", false);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert_eq!(
		run.after,
		run.before.replace(
			"\n# default route\n[[transport]] # catch-all\nkind = 'relay'\nhost = 'smtp.example.net'\nport  =  587 # submission\nstarttls = true\nusername = 'u' # who\npassword = 'p-secret'\n",
			""
		) + "# default route\n# catch-all\n# submission\n# who\n"
	);
	assert_eq!(run.status, "relay saved\nThe server must be restarted.\n");
}

#[test]
fn dry_run_prints_the_diff_and_writes_nothing() {
	let run = run(&["remove", "--dry-run"], "", true);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert!(
		run.out.contains("-host = 'smtp.example.net'"),
		"{}",
		run.out
	);
	assert_eq!(run.after, run.before, "dry-run must not write");
	assert!(run.status.is_empty(), "dry-run must not report a save");
}

#[test]
fn invalid_input_is_refused_and_leaves_the_file_untouched() {
	for (args, stdin, message) in [
		(
			vec!["add", "--host", "h.example.net", "--username", "u"],
			"p\n",
			"--username requires --tls starttls or implicit: credentials are never sent in plaintext",
		),
		(
			vec![
				"add",
				"--domain",
				"x.org",
				"--host",
				"h.example.net",
				"--starttls",
				"--username",
				"u",
			],
			"",
			"--username needs --password-stdin: pipe the password in as one line",
		),
		(
			vec!["add", "--host", "h.example.net", "--password-stdin"],
			"p\n",
			"--password-stdin needs --username",
		),
		(
			vec!["add", "--host", "bad host"],
			"",
			"--host \"bad host\" is not a host name or address (letters, digits, '-', '.', '_' and ':')",
		),
		(
			vec!["add", "--host", "h.example.net", "--socks-proxy", "proxy"],
			"",
			"--socks-proxy \"proxy\" must be HOST:PORT",
		),
		(
			vec!["add", "--host", "h.example.net", "--port", "0"],
			"",
			"--port must be between 1 and 65535",
		),
		(
			vec!["add", "--account", "a@b", "--host", "h.example.net"],
			"",
			"--account \"a@b\" is not a local account name",
		),
		(
			vec!["add", "--domain", "example.org", "--host", "h.example.net"],
			"",
			"Domain example.org already has a Fail transport rule; remove it from the configuration first",
		),
		(
			vec![
				"add",
				"--host",
				"h.example.net",
				"--starttls",
				"--username",
				"u",
				"--password-stdin",
			],
			"pa${HOME}ss\n",
			"the relay password contains \"${\", which the configuration loader would expand as an environment reference",
		),
		(
			vec![
				"add",
				"--host",
				"h.example.net",
				"--starttls",
				"--username",
				"u",
				"--password-stdin",
			],
			"",
			"no relay password on stdin: pipe it in as one line",
		),
		(
			vec!["remove", "--account", "alice"],
			"",
			"no relay is configured for account alice",
		),
		(
			vec!["remove", "--domain", "example.org"],
			"",
			"no relay is configured for domain example.org",
		),
	] {
		let run = run(&args, stdin, false);
		assert_eq!(run.result.unwrap_err(), message, "{args:?}");
		assert!(run.after == run.before, "{args:?} must not change the file");
	}
}

#[test]
fn remove_leaves_a_non_relay_rule_with_the_same_selector_alone() {
	let (_dir, file) = test_config(
		"\n[[transport]]\ndomain = 'example.net'\nkind = 'fail'\n\n[[transport]]\ndomain = 'example.net'\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 25\n",
	);
	let before = std::fs::read_to_string(file.path()).unwrap();
	let _ = execute_with(
		file.path(),
		parse(&["remove", "--domain", "example.net"]),
		false,
		false,
		&mut std::io::BufReader::new(std::io::empty()),
		&mut Vec::new(),
		&mut Vec::new(),
		no_restart,
	)
	.unwrap();
	assert_eq!(
		std::fs::read_to_string(file.path()).unwrap(),
		before.replace(
			"\n[[transport]]\ndomain = 'example.net'\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 25\n",
			""
		),
		"only the relay rule may be removed; the fail rule for the same domain stays"
	);
}

#[test]
fn add_seals_the_password_when_encryption_is_on_and_keeps_a_sealed_one_sealed() {
	use std::os::unix::fs::PermissionsExt;
	let keys = tempfile::tempdir().expect("tempdir");
	let key = keys.path().join("server.key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let storage = |on: bool| {
		format!("[storage]\nencrypt_at_rest = {on}\nencryption_key_file = {key:?}\n{RULES}")
	};
	let add = |file: &std::path::Path, password: &str| {
		execute_with(
			file,
			parse(&[
				"add",
				"--host",
				"smtp.example.net",
				"--starttls",
				"--username",
				"u",
				"--password-stdin",
			]),
			false,
			false,
			&mut std::io::BufReader::new(password.as_bytes()),
			&mut Vec::new(),
			&mut Vec::new(),
			no_restart,
		)
		.unwrap_or_else(|error| panic!("{error}"))
	};
	let password = |file: &std::path::Path| {
		let config = Config::load(file).expect("loads");
		assert!(
			config.sealing.plain.is_empty(),
			"{:?}",
			config.sealing.plain
		);
		config.transport[0].password.clone()
	};
	let (_dir, file) = test_config(&storage(true));

	let _ = add(file.path(), "first-pass\n");
	let after = std::fs::read_to_string(file.path()).expect("config");
	assert!(after.contains("enc:v1:"), "{after}");
	assert!(!after.contains("first-pass"), "{after}");
	assert_eq!(password(file.path()).as_deref(), Some("first-pass"));

	std::fs::write(
		file.path(),
		after.replace("encrypt_at_rest = true", "encrypt_at_rest = false"),
	)
	.expect("switch off");
	let _ = add(file.path(), "second-pass\n");
	let after = std::fs::read_to_string(file.path()).expect("config");
	assert!(!after.contains("second-pass"), "{after}");
	assert_eq!(password(file.path()).as_deref(), Some("second-pass"));
}

#[test]
fn add_with_implicit_tls_writes_the_tls_key_and_defaults_to_465() {
	let run = run(
		&[
			"add",
			"--domain",
			"example.net",
			"--host",
			"relay.example.net",
			"--tls",
			"implicit",
			"--username",
			"mailer",
			"--password-stdin",
		],
		"s3cret-pass\n",
		false,
	);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert!(
		run.after.contains(
			"port = 465\ntls = \"implicit\"\nusername = \"mailer\"\npassword = \"s3cret-pass\"\n"
		),
		"{}",
		run.after
	);
}

#[test]
fn tls_starttls_writes_what_the_starttls_flag_writes() {
	let written = |flags: &[&str]| {
		let mut args = vec!["add", "--domain", "example.net", "--host", "h.example.net"];
		args.extend_from_slice(flags);
		let run = run(&args, "", false);
		assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
		// Each run has a data directory of its own, so only the rules compare.
		let rules = run.after.find("[[transport]]").expect("a rule");
		run.after[rules..].to_string()
	};
	assert_eq!(written(&["--tls", "starttls"]), written(&["--starttls"]));
	assert!(written(&["--tls", "starttls"]).contains("port = 587\nstarttls = true\n"));
	assert!(written(&["--tls", "opportunistic"]).contains("port = 25\n"));
}

#[test]
fn the_tls_and_starttls_flags_do_not_mix() {
	let parsed = <crate::cli::Cli as clap::Parser>::try_parse_from([
		"epistle",
		"relay",
		"add",
		"--host",
		"h.example.net",
		"--tls",
		"implicit",
		"--starttls",
	]);
	assert_eq!(
		parsed.err().map(|error| error.kind()),
		Some(clap::error::ErrorKind::ArgumentConflict)
	);
}

#[test]
fn an_implicit_tls_rule_is_listed_and_shown_as_such() {
	let (_dir, file) = test_config(
		"\n[[transport]]\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 465\ntls = 'implicit'\n",
	);
	for (args, expected) in [
		(
			["list"],
			"default\tsmtp.example.net:465\ttls=implicit\tauth=no\n",
		),
		(["show"], "port\t465\ntls\timplicit\n"),
	] {
		let mut out = Vec::new();
		let _ = execute_with(
			file.path(),
			parse(&args),
			false,
			false,
			&mut std::io::BufReader::new(std::io::empty()),
			&mut out,
			&mut Vec::new(),
			no_restart,
		)
		.unwrap();
		let out = String::from_utf8(out).unwrap();
		assert!(out.contains(expected), "{out}");
	}
}

#[test]
fn adding_implicit_tls_over_a_starttls_rule_leaves_one_key() {
	let run = run(
		&[
			"add",
			"--host",
			"smtp.example.net",
			"--tls",
			"implicit",
			"--port",
			"465",
		],
		"",
		false,
	);
	assert_eq!(run.result.unwrap(), ExitCode::SUCCESS);
	assert!(run.before.contains("starttls = true"), "{}", run.before);
	assert!(!run.after.contains("starttls"), "{}", run.after);
	assert_eq!(
		run.after.matches("tls = \"implicit\"").count(),
		1,
		"{}",
		run.after
	);
}

#[test]
fn an_opportunistic_rule_is_listed_by_its_mode() {
	let (_dir, file) =
		test_config("\n[[transport]]\nkind = 'relay'\nhost = 'smtp.example.net'\nport = 25\n");
	for (args, expected) in [
		(
			["list"],
			"default\tsmtp.example.net:25\ttls=opportunistic\tauth=no\n",
		),
		(["show"], "port\t25\ntls\topportunistic\n"),
	] {
		let mut out = Vec::new();
		let _ = execute_with(
			file.path(),
			parse(&args),
			false,
			false,
			&mut std::io::BufReader::new(std::io::empty()),
			&mut out,
			&mut Vec::new(),
			no_restart,
		)
		.unwrap();
		let out = String::from_utf8(out).unwrap();
		assert!(out.contains(expected), "{out}");
	}
}
