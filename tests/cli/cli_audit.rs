//! A change made from the command line leaves the audit line the API leaves.

use std::io::Write;
use std::process::{Command, Stdio};

/// Run the command, which has to succeed, and give what it wrote to stderr.
fn epistle(args: &[&str], stdin: &[u8]) -> String {
	let mut child = Command::new(env!("CARGO_BIN_EXE_epistle"))
		.args(args)
		.env("NO_COLOR", "1")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("spawn");
	child
		.stdin
		.take()
		.expect("stdin")
		.write_all(stdin)
		.expect("write");
	let output = child.wait_with_output().expect("wait");
	assert!(
		output.status.success(),
		"{args:?}: {}",
		String::from_utf8_lossy(&output.stderr)
	);
	String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn each_account_command_writes_the_line_of_its_api_twin() {
	let dir = tempfile::tempdir().unwrap();
	let data = dir.path().join("data");
	let config = dir.path().join("mail.toml");
	let srs = "x".repeat(32);
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {data:?}\ndomains = [\"example.org\"]\nsrs_secret = \"{srs}\"\n[audit]\nkeep_days = 30\n"
		),
	)
	.unwrap();
	std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
	let config = config.to_str().unwrap();
	let password = b"Zq8!vT3#mL0@pW6$\n";
	for name in ["alice", "bob"] {
		let address = format!("{name}@example.org");
		epistle(
			&[
				"account",
				"--config",
				config,
				"add",
				name,
				"--address",
				&address,
			],
			password,
		);
	}
	let commands: &[(&[&str], &str)] = &[
		(
			&["account", "set-name", "alice", "Alice A"],
			"account.display_name_changed",
		),
		(
			&["account", "protocols", "alice", "imap,smtp"],
			"account.services_changed",
		),
		(&["account", "sign-out", "alice"], "account.signed_out"),
		(
			&["account", "forward", "add", "alice", "x@example.net"],
			"account.forward_changed",
		),
		(
			&["account", "forward", "remove", "alice", "x@example.net"],
			"account.forward_changed",
		),
		(&["account", "password", "alice"], "account.password_reset"),
		(
			&["account", "remove", "bob", "--queue", "discard", "--yes"],
			"account.removed",
		),
		(
			&["app-password", "create", "alice", "phone"],
			"app_password.created",
		),
		(
			&["app-password", "revoke", "alice", "phone", "--yes"],
			"app_password.revoked",
		),
	];
	let lines = |event: &str| -> usize {
		std::fs::read_dir(data.join("audit"))
			.unwrap()
			.map(|file| std::fs::read_to_string(file.unwrap().path()).unwrap())
			.map(|text| text.matches(event).count())
			.sum()
	};
	assert!(lines("account.created") >= 2);
	// An account is named by the pseudonym of its identifier: `acct-` and 32
	// hexadecimal digits, where the one of a name has 12.
	let of_identifiers = || {
		for file in std::fs::read_dir(data.join("audit")).unwrap() {
			let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
			for line in text.lines() {
				if let Some((_, rest)) = line.split_once("\"account\":\"") {
					let shown = rest.split('"').next().unwrap();
					assert_eq!(shown.len(), "acct-".len() + 32, "{line}");
				}
			}
		}
	};
	of_identifiers();
	for (command, event) in commands {
		let before = lines(event);
		let mut args = vec![command[0], "--config", config];
		args.extend_from_slice(&command[1..]);
		let input: &[u8] = if command[1] == "password" {
			password
		} else {
			b""
		};
		epistle(&args, input);
		assert!(lines(event) > before, "{command:?} wrote no {event}");
		of_identifiers();
		if *event == "account.removed" {
			assert_eq!(lines(event), before + 1, "{command:?} wrote one removal");
		}
	}
}

#[test]
fn a_command_that_cannot_open_the_key_goes_on_and_names_no_account() {
	let dir = tempfile::tempdir().unwrap();
	let data = dir.path().join("data");
	let config = dir.path().join("mail.toml");
	let srs = "x".repeat(32);
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {data:?}\ndomains = [\"example.org\"]\nsrs_secret = \"{srs}\"\n[audit]\nkeep_days = 30\n"
		),
	)
	.unwrap();
	std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
	let config = config.to_str().unwrap();
	let password = b"Zq8!vT3#mL0@pW6$\n";
	let add = |name: &str| {
		let address = format!("{name}@example.org");
		epistle(
			&[
				"account",
				"--config",
				config,
				"add",
				name,
				"--address",
				&address,
			],
			password,
		)
	};
	add("alice");
	// A directory where the lock of the key goes: the key cannot be opened.
	let lock = data.join(".log-pseudonym.key.lock");
	std::fs::remove_file(&lock).unwrap();
	std::fs::create_dir(&lock).unwrap();
	let runs = [
		(add("carol"), "account.created"),
		(
			epistle(
				&[
					"app-password",
					"--config",
					config,
					"create",
					"alice",
					"phone",
				],
				b"",
			),
			"app_password.created",
		),
	];
	let text: String = std::fs::read_dir(data.join("audit"))
		.unwrap()
		.map(|file| std::fs::read_to_string(file.unwrap().path()).unwrap())
		.collect();
	for (stderr, event) in runs {
		assert!(stderr.contains("log pseudonym key"), "{event}: {stderr}");
		let last = text.lines().rfind(|line| line.contains(event)).unwrap();
		assert!(last.contains("\"account\":\"unavailable\""), "{last}");
	}
}
