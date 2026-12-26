//! A run that ends before it has anything to keep, refused or answered no,
//! leaves the data directory as it found it, and the next run starts
//! normally; a lock someone else holds is never removed.

use std::path::Path;
use std::process::ExitCode;

use super::super::journal::{Kind, State};
use super::super::{Options, Scope, execute, lock};
use super::fixture::{KEYS, Server, rotate_dir, run_scoped, server};
use super::resume::{planned, save_journal, step_of};
use crate::api::ApiKeyStore;
use crate::cli::prompt::script::scripted;
use crate::cli::stack::StackAction;
use crate::config::Config;

const NOW: u64 = 1_900_000_000;

/// One run of the accounts reset without `--yes`.
fn ask(config: &Path) -> (ExitCode, String) {
	ask_in(config, Scope::Accounts)
}

/// One run of `scope` without `--yes`.
fn ask_in(config: &Path, scope: Scope) -> (ExitCode, String) {
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let options = Options {
		yes: false,
		json: true,
		now: NOW,
		scope,
	};
	let code = execute(
		config,
		options,
		&mut out,
		&mut status,
		|_: &Config, _: StackAction| ExitCode::SUCCESS,
	);
	(code, String::from_utf8(status).unwrap())
}

#[test]
fn a_run_refused_for_lack_of_yes_leaves_no_lock_and_the_next_run_starts() {
	let server = server();
	assert!(!rotate_dir(&server).exists());
	let (code, _) = ask(&server.config);
	assert_eq!(code, ExitCode::from(2));
	assert!(
		!rotate_dir(&server).exists(),
		"the refusal left {} behind",
		rotate_dir(&server).display()
	);
	let ran = run_scoped(&server.config, NOW, Scope::Accounts);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
}

#[test]
fn a_no_at_the_question_leaves_no_lock_either() {
	let server = server();
	let run = scripted(true, None, "n\n", || ask(&server.config));
	assert_ne!(run.value.0, ExitCode::SUCCESS);
	assert!(!rotate_dir(&server).exists());
	let ran = run_scoped(&server.config, NOW, Scope::Accounts);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
}

#[test]
fn a_lock_that_another_run_holds_is_reported_and_kept() {
	let server = server();
	let held = lock(&server.data_dir)
		.expect("lock")
		.expect("nobody holds it yet");
	let (code, _) = ask(&server.config);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(
		rotate_dir(&server).join("lock").exists(),
		"the holder's lock file was removed"
	);
	let ran = run_scoped(&server.config, NOW, Scope::Accounts);
	assert_eq!(ran.code, ExitCode::FAILURE);
	drop(held);
}

/// Leave the journal of a run cut while it was preparing the first API key,
/// with no intent and no secret kept for it.
fn cut_while_preparing_a_key(server: &Server) {
	let (mut steps, notes) = planned(server);
	let step = step_of(&mut steps, Kind::ApiKey, KEYS[0]);
	step.state = State::Prepared;
	step.intent = None;
	save_journal(server, steps, notes);
}

#[test]
fn a_no_to_a_resumed_run_that_would_reset_a_step_leaves_the_journal_as_it_is() {
	let server = server();
	cut_while_preparing_a_key(&server);
	let journal = rotate_dir(&server).join("journal.json");
	let before = std::fs::read(&journal).unwrap();
	let run = scripted(true, None, "n\n", || ask_in(&server.config, Scope::All));
	assert_ne!(run.value.0, ExitCode::SUCCESS);
	assert_eq!(run.unread, 0, "the question was not asked");
	assert_eq!(
		std::fs::read(&journal).unwrap(),
		before,
		"the journal changed after a no"
	);
	let ran = run_scoped(&server.config, NOW, Scope::All);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	let stored = ApiKeyStore::open(&server.data_dir)
		.unwrap()
		.hash_of(KEYS[0])
		.unwrap();
	assert_ne!(
		stored, server.key_hashes[0],
		"the next run did not reset the step"
	);
}

#[test]
fn an_unreadable_secrets_file_stops_a_resumed_run_before_the_question() {
	let server = server();
	cut_while_preparing_a_key(&server);
	let dir = rotate_dir(&server);
	std::fs::write(dir.join("secrets.json"), b"{ not json").unwrap();
	let journal = dir.join("journal.json");
	let before = std::fs::read(&journal).unwrap();
	let run = scripted(true, None, "n\n", || ask_in(&server.config, Scope::All));
	assert_eq!(run.value.0, ExitCode::FAILURE);
	assert_eq!(
		run.unread, 2,
		"the question was asked before the secrets file was read"
	);
	assert_eq!(
		std::fs::read(&journal).unwrap(),
		before,
		"the journal changed"
	);
	assert_eq!(
		std::fs::read(dir.join("secrets.json")).unwrap(),
		b"{ not json"
	);
}
