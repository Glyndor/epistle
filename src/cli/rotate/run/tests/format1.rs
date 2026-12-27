//! A journal of format 1 (no step has an id) whose webhook secret was lost is
//! resumed, stays loadable when the run stops, and finishes on the next run.

use std::process::ExitCode;

use crate::config::Config;

use super::super::journal::{Intent, Journal, Kind, Scope, State};
use super::fixture::{rotate_dir, run, server};
use super::resume::{NOW, planned, random_secret, step_of};

/// A journal of format 1, whose steps carry no id, and whose webhook secret was
/// lost: the resumed run adds a restart step in the same format, stops at it
/// (the restart fails), and the journal it leaves loads again and finishes.
#[test]
fn a_format_1_journal_with_a_lost_webhook_secret_stays_loadable_and_finishes() {
	let server = server();
	let (mut steps, notes) = planned(&server);
	let hook = step_of(&mut steps, Kind::WebhookSecret, "");
	hook.state = State::Done;
	hook.intent = Some(Intent::Replace {
		old: None,
		new: crate::api::api_keys::sha256_hash(&random_secret()),
	});
	steps.retain(|step| step.kind != Kind::Restart);
	for step in steps.iter_mut() {
		step.id = None;
	}
	let mut journal = Journal::new(Scope::All, NOW, steps, notes);
	journal.version = 1;
	drop(super::super::lock(&server.data_dir).unwrap());
	let dir = super::super::journal::dir(&server.data_dir);
	journal.save(&dir).expect("the format 1 journal is saved");
	let compose = crate::cli::init::compose_file_path(&server.data_dir);
	std::fs::create_dir_all(compose.parent().expect("a directory")).unwrap();
	std::fs::write(&compose, "").unwrap();

	let (mut out, mut status) = (Vec::new(), Vec::new());
	let code = super::super::execute(
		&server.config,
		super::super::Options {
			yes: true,
			json: true,
			now: NOW + 60,
			scope: Scope::All,
		},
		&mut out,
		&mut status,
		|_: &Config, _: crate::cli::stack::StackAction| ExitCode::FAILURE,
	);
	assert_ne!(
		code,
		ExitCode::SUCCESS,
		"the restart failed, so the run stopped"
	);
	assert!(
		Journal::load(&dir)
			.expect("the journal the run left loads")
			.is_some(),
		"the run left its journal"
	);

	let ran = run(&server.config, NOW + 120);
	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	assert!(!rotate_dir(&server).join("journal.json").exists());
}
