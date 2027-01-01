//! Every leaf command is run with `--json` against a seeded temporary
//! setup, and its stdout must be exactly one JSON document when it
//! succeeds and empty when it is refused. This is what makes "takes
//! `--json`" mean "honours `--json`": a command that declares the flag and
//! prints text, or prints two documents, fails here.
//!
//! The leaves are found by walking `--help`, and each must be in `CASES`,
//! in `SKIPPED` (`sweep_skipped.rs`) with its reason, or in `EXEMPT`, so a new
//! command cannot be added without choosing.

use std::collections::BTreeSet;

use crate::harness::{PASSWORD, add_account, env, epistle};
use crate::sweep_cases::CASES;
use crate::sweep_skipped::SKIPPED;

/// Leaves that read no configuration file and so take no `--config`.
const NO_CONFIG: &[&str] = &[
	"dkim-keygen",
	"storage-keygen",
	"oauth-keygen",
	"token-hash",
];

/// What a case must do.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Expect {
	/// Exit 0 and one JSON document on stdout.
	Done,
	/// Refused with this exit code and nothing on stdout.
	Refused(i32),
}

/// Leaves whose stdout is the product, or that never return. They take no
/// `--json`; `src/cli/tests/json_everywhere.rs` holds the reasons.
const EXEMPT: &[&str] = &[
	"serve",
	"local",
	"mta-sts-serve",
	"stack logs",
	"completions",
	"export",
	"backup create",
	"report-abuse",
	"mobileconfig",
	"autoconfig",
	"autodiscover",
];

/// `--help` of `path`, and the leaves below it.
fn leaves(path: &[&str], found: &mut BTreeSet<String>) {
	let mut args = path.to_vec();
	args.push("--help");
	let help = String::from_utf8_lossy(&epistle(&args, b"").stdout).into_owned();
	let commands: Vec<&str> = help
		.split("Commands:\n")
		.nth(1)
		.map(|rest| rest.split("\n\n").next().unwrap_or(rest))
		.into_iter()
		.flat_map(str::lines)
		.filter_map(|line| line.strip_prefix("  "))
		.filter_map(|line| line.split_whitespace().next())
		.filter(|name| *name != "help")
		.collect();
	if commands.is_empty() {
		found.insert(path.join(" "));
		return;
	}
	for name in commands {
		let mut child = path.to_vec();
		child.push(name);
		leaves(&child, found);
	}
}

#[test]
fn every_leaf_is_run_here_skipped_with_a_reason_or_exempt() {
	let mut found = BTreeSet::new();
	leaves(&[], &mut found);
	assert!(
		found.len() > 100,
		"the walk found only {} leaves",
		found.len()
	);
	let known: BTreeSet<String> = CASES
		.iter()
		.map(|(path, _, _)| (*path).to_string())
		.chain(SKIPPED.iter().map(|(path, _)| (*path).to_string()))
		.chain(EXEMPT.iter().map(|path| (*path).to_string()))
		.collect();
	let unplaced: Vec<&String> = found.difference(&known).collect();
	assert!(
		unplaced.is_empty(),
		"leaves that are neither run, skipped nor exempt: {unplaced:?}"
	);
	// A name that is a command with an action of its own (`queue`,
	// `delivery`) is the form without the action, not a missing command.
	let gone: Vec<&String> = known
		.difference(&found)
		.filter(|name| {
			!found
				.iter()
				.any(|leaf| leaf.starts_with(&format!("{name} ")))
		})
		.collect();
	assert!(gone.is_empty(), "named here but not a command: {gone:?}");
}

fn write_compose(env: &crate::harness::Env) {
	let compose = env.data_dir().join("compose/compose.yaml");
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose dir");
	std::fs::write(
		&compose,
		r#"{"services":{"mail":{"mem_limit":"1g","pids_limit":1024},"db":{"mem_limit":"1g","pids_limit":256},"clamav":{"mem_limit":"3g","pids_limit":128},"freshclam":{"mem_limit":"2g","pids_limit":32}}}"#,
	)
	.expect("write compose");
}

#[test]
fn every_leaf_honours_json() {
	let env = env(
		"srs_secret = \"0123456789abcdef0123456789abcdef\"\n[storage]\ndelivery_log_days = 7\n",
	);
	add_account(&env, "bob");
	let tmp = env.dir.path().to_string_lossy().into_owned();
	let mut problems = Vec::new();
	for (path, args, expect) in CASES {
		// The limits live in the compose file, which only these cases need:
		// with it present a configuration edit would try to restart the stack.
		if path.starts_with("stack resources") {
			write_compose(&env);
		}
		if *path == "suppression import" {
			std::fs::write(
				env.dir.path().join("sweep-suppression.txt"),
				"imported@example.net\n",
			)
			.expect("write sweep-suppression.txt");
		}
		if *path == "account keys add" {
			// A version 4 public key packet and a user identifier.
			let mut key = vec![0xc6, 12, 4, 0, 0, 0, 1, 22, 9, 9, 9, 9, 9, 9, 0xcd, 17];
			key.extend_from_slice(b"alice@example.org");
			std::fs::write(env.dir.path().join("sweep-key.pgp"), key).expect("write sweep-key.pgp");
		}
		if *path == "attachments check" {
			std::fs::write(
				env.dir.path().join("sweep.eml"),
				"From: x@example.net\r\nSubject: hi\r\n\r\nhello\r\n",
			)
			.expect("write sweep.eml");
		}
		let mut full: Vec<String> = path.split(' ').map(str::to_string).collect();
		full.extend(args.iter().map(|arg| arg.replace("@TMP", &tmp)));
		if !NO_CONFIG.contains(path) {
			full.extend(["--config".into(), env.config.clone()]);
		}
		full.push("--json".into());
		let refs: Vec<&str> = full.iter().map(String::as_str).collect();
		let output = epistle(&refs, PASSWORD);
		let code = output.status.code().unwrap_or(-1);
		let stdout = String::from_utf8_lossy(&output.stdout);
		let documents = serde_json::Deserializer::from_str(&stdout)
			.into_iter::<serde_json::Value>()
			.collect::<Result<Vec<_>, _>>();
		let stderr = String::from_utf8_lossy(&output.stderr);
		let verdict = match (expect, &documents) {
			(Expect::Done, Ok(docs)) if code == 0 && docs.len() == 1 => None,
			(Expect::Refused(want), _) if code == *want && stdout.is_empty() => None,
			(_, Ok(docs)) => Some(format!("exit {code}, {} documents", docs.len())),
			(_, Err(error)) => Some(format!("exit {code}, stdout is not JSON: {error}")),
		};
		if let Some(verdict) = verdict {
			problems.push(format!(
				"{path} {args:?} wanted {expect:?}: {verdict}; stderr: {}",
				stderr.lines().next().unwrap_or("")
			));
		}
	}
	assert!(problems.is_empty(), "{}", problems.join("\n"));
}
