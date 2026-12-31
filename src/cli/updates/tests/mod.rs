use std::process::ExitCode;

use super::*;
use crate::cli::resource::test_config;
use crate::updates::tests::{Server, Signer, sample};

fn no_restart(_: &Config, _: StackAction) -> ExitCode {
	panic!("a test host has no compose file, so nothing may be restarted")
}

/// Run `action` against the configuration at `path`, with `server` standing
/// for whatever address it names; the exit code and what was printed.
fn run_at(path: &Path, action: UpdatesCli, server: &Server, signer: &Signer) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = execute_with(
		path,
		action,
		false,
		false,
		&mut out,
		&mut Vec::new(),
		|_| Ok(Source::local(&server.url, signer.key())),
		no_restart,
	)
	.expect("command");
	(code, String::from_utf8(out).expect("utf-8"))
}

#[test]
fn check_says_that_a_release_exists() {
	let (_dir, file) = test_config("");
	let signer = Signer::new();
	let server = Server::start(signer.publish(&sample(10, &[("999.0.0", 5, true)])));
	let (code, out) = run_at(file.path(), UpdatesCli::Check, &server, &signer);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(
		out.contains("a release exists: 999.0.0 (fixes a security problem)"),
		"{out}"
	);
	assert!(out.contains("upgrade"), "{out}");
}

#[test]
fn disabling_edits_the_section_and_then_nothing_is_asked() {
	let (_dir, file) = test_config("");
	let signer = Signer::new();
	let server = Server::start(signer.publish(&sample(10, &[("999.0.0", 5, false)])));
	assert_eq!(
		run_at(file.path(), UpdatesCli::Disable, &server, &signer).0,
		ExitCode::SUCCESS
	);
	assert!(!Config::load(file.path()).expect("load").updates.check);
	let (code, out) = run_at(file.path(), UpdatesCli::Check, &server, &signer);
	assert_eq!(code, ExitCode::from(crate::cli::exit::POLICY));
	assert!(out.is_empty(), "{out}");
	assert!(server.requests().is_empty(), "no connection when disabled");
	assert_eq!(
		run_at(file.path(), UpdatesCli::Enable, &server, &signer).0,
		ExitCode::SUCCESS
	);
	assert!(Config::load(file.path()).expect("load").updates.check);
}

#[test]
fn enabling_what_is_already_on_leaves_the_file_as_it_was() {
	let (_dir, file) = test_config("");
	let before = std::fs::read_to_string(file.path()).expect("read");
	let signer = Signer::new();
	let server = Server::start(Vec::new());
	assert_eq!(
		run_at(file.path(), UpdatesCli::Enable, &server, &signer).0,
		ExitCode::SUCCESS
	);
	assert_eq!(std::fs::read_to_string(file.path()).expect("read"), before);
}

#[test]
fn the_directory_of_a_local_harness_asks_for_nothing() {
	let (dir, file) = test_config("");
	std::fs::write(dir.path().join(crate::cli::local::MARKER_FILE), "").expect("marker");
	let signer = Signer::new();
	let server = Server::start(signer.publish(&sample(10, &[("999.0.0", 5, false)])));
	let (code, out) = run_at(file.path(), UpdatesCli::Check, &server, &signer);
	assert_eq!(code, ExitCode::from(crate::cli::exit::POLICY));
	assert!(out.is_empty(), "{out}");
	assert!(server.requests().is_empty(), "a connection was made");
}

#[test]
fn a_switch_waits_for_the_other_writer_and_keeps_its_change() {
	for (action, extra, wanted) in [
		(UpdatesCli::Disable, "", false),
		(UpdatesCli::Enable, "[updates]\ncheck = false\n", true),
	] {
		let (_dir, file) = test_config(extra);
		let path = file.path();
		let held = crate::cli::service::lock::acquire(path).expect("lock");
		std::thread::scope(|scope| {
			let (sent, received) = std::sync::mpsc::channel();
			scope.spawn(move || {
				let code = execute_with(
					path,
					action,
					false,
					false,
					&mut Vec::new(),
					&mut Vec::new(),
					|_| Err("a switch asks for nothing".to_string()),
					no_restart,
				);
				sent.send(code.expect("command")).expect("result");
			});
			let early = received.recv_timeout(std::time::Duration::from_millis(200));
			let mut text = std::fs::read_to_string(path).expect("read");
			text.push_str("# concurrent writer\n");
			std::fs::write(path, text).expect("write");
			drop(held);
			assert_eq!(early, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
			let code = received.recv_timeout(std::time::Duration::from_secs(10));
			assert_eq!(code, Ok(ExitCode::SUCCESS));
		});
		assert_eq!(Config::load(path).expect("load").updates.check, wanted);
		let text = std::fs::read_to_string(path).expect("read");
		assert!(text.contains("# concurrent writer"), "{text}");
	}
}

#[test]
fn disabling_keeps_the_configured_address() {
	let url = "https://mirror.example.org/releases.json";
	let (_dir, file) = test_config(&format!("[updates]\nurl = \"{url}\"\n"));
	let signer = Signer::new();
	let server = Server::start(Vec::new());
	assert_eq!(
		run_at(file.path(), UpdatesCli::Disable, &server, &signer).0,
		ExitCode::SUCCESS
	);
	let updates = Config::load(file.path()).expect("load").updates;
	assert!(!updates.check);
	assert_eq!(updates.url, url);
}

/// What `check` prints for a list made at `published` that names `CURRENT` as
/// the newest release, in the JSON form when `json`.
fn check_output(published: u64, json: bool) -> String {
	let (_dir, file) = test_config("");
	let signer = Signer::new();
	let server = Server::start(signer.publish(&sample(published, &[(CURRENT, 5, false)])));
	let mut out = Vec::new();
	let code = execute_with(
		file.path(),
		UpdatesCli::Check,
		false,
		json,
		&mut out,
		&mut Vec::new(),
		|_| Ok(Source::local(&server.url, signer.key())),
		no_restart,
	)
	.expect("command");
	assert_eq!(code, ExitCode::SUCCESS);
	String::from_utf8(out).expect("utf-8")
}

#[test]
fn check_names_the_day_of_a_current_list() {
	let out = check_output(crate::updates::task::unix_now(), false);
	assert_eq!(
		out.trim_end(),
		format!("up to date: no release is newer than {CURRENT} in the list of 2026-09-21")
	);
}

#[test]
fn check_reads_an_old_list_as_unknown() {
	let out = check_output(10, false);
	assert_eq!(
		out.trim_end(),
		"unknown: the release list is from 2026-09-21, too old to say that no newer release exists"
	);
}

#[test]
fn check_json_names_the_day_of_the_list() {
	let out = check_output(crate::updates::task::unix_now(), true);
	let value: serde_json::Value = serde_json::from_str(&out).expect("json");
	assert_eq!(value["list_date"], "2026-09-21");
	assert_eq!(value["update_available"], false);
	assert_eq!(value["current"], CURRENT);
}
