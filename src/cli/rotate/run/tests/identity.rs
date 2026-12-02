//! Every step keeps its new secret under a name of its own, and a journal
//! written before steps had ids is read only when that is still true.

use super::super::journal::{Journal, Kind, Scope, Step};

/// A journal of format 1, as an earlier build wrote it: no ids.
fn legacy(dir: &std::path::Path, steps: &[Step]) {
	let steps: Vec<Step> = steps
		.iter()
		.map(|step| Step {
			id: None,
			..step.clone()
		})
		.collect();
	let mut journal = Journal::new(Scope::All, 1, steps, Vec::new());
	journal.version = 1;
	journal.save(dir).unwrap();
}

#[test]
fn owners_and_labels_that_hold_a_colon_get_different_secret_names() {
	let first = Step::pending(Kind::AppPassword, "c", Some("a:b"));
	let second = Step::pending(Kind::AppPassword, "b:c", Some("a"));
	assert_ne!(first.secret_key(), second.secret_key());
	let same = Step::pending(Kind::AppPassword, "c", Some("a:b"));
	assert_ne!(first.secret_key(), same.secret_key(), "one id per step");
	assert_eq!(first.id.unwrap().get_version_num(), 7);
}

#[test]
fn a_new_journal_is_written_with_ids_and_read_back() {
	let dir = tempfile::tempdir().unwrap();
	let steps = vec![
		Step::pending(Kind::AppPassword, "c", Some("a:b")),
		Step::pending(Kind::AppPassword, "b:c", Some("a")),
	];
	Journal::new(Scope::All, 1, steps.clone(), Vec::new())
		.save(dir.path())
		.unwrap();
	let loaded = Journal::load(dir.path()).unwrap().unwrap();
	assert_eq!(loaded.version, 2);
	assert_eq!(loaded.steps, steps);
}

#[test]
fn a_journal_of_format_2_without_an_id_is_refused() {
	let dir = tempfile::tempdir().unwrap();
	let mut step = Step::pending(Kind::ApiKey, "ci", None);
	step.id = None;
	Journal::new(Scope::All, 1, vec![step], Vec::new())
		.save(dir.path())
		.unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("no valid id"), "{error}");
}

#[test]
fn a_journal_of_format_2_with_a_repeated_id_is_refused() {
	let dir = tempfile::tempdir().unwrap();
	let first = Step::pending(Kind::ApiKey, "ci", None);
	let mut second = Step::pending(Kind::ApiKey, "ci", None);
	second.id = first.id;
	Journal::new(Scope::All, 1, vec![first, second], Vec::new())
		.save(dir.path())
		.unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("steps 1 and 2"), "{error}");
}

#[test]
fn a_journal_of_format_1_without_a_collision_is_loaded() {
	let dir = tempfile::tempdir().unwrap();
	let steps = vec![
		Step::pending(Kind::ApiKey, "ci", None),
		Step::pending(Kind::AppPassword, "phone", Some("alice")),
	];
	legacy(dir.path(), &steps);
	let loaded = Journal::load(dir.path()).unwrap().unwrap();
	assert_eq!(loaded.version, 1);
	assert_eq!(loaded.steps[1].secret_key(), "app-password:alice:phone");
	assert!(loaded.steps.iter().all(|step| step.id.is_none()));
}

#[test]
fn a_journal_of_format_1_whose_names_collide_is_refused_before_anything_runs() {
	let dir = tempfile::tempdir().unwrap();
	let steps = vec![
		Step::pending(Kind::AppPassword, "c", Some("a:b")),
		Step::pending(Kind::AppPassword, "b:c", Some("a")),
	];
	legacy(dir.path(), &steps);
	let before = std::fs::read(dir.path().join("journal.json")).unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("steps 1 and 2"), "{error}");
	assert!(
		!error.contains("a:b"),
		"the message names an account: {error}"
	);
	assert_eq!(
		std::fs::read(dir.path().join("journal.json")).unwrap(),
		before
	);
}

#[test]
fn a_repeated_id_is_refused_whatever_the_kinds() {
	let dir = tempfile::tempdir().unwrap();
	let first = Step::pending(Kind::ApiKey, "ci", None);
	let mut second = Step::pending(Kind::AppPassword, "phone", Some("alice"));
	second.id = first.id;
	assert_ne!(first.secret_key(), second.secret_key());
	Journal::new(Scope::All, 1, vec![first, second], Vec::new())
		.save(dir.path())
		.unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("steps 1 and 2"), "{error}");
	assert!(error.contains("repeat an id"), "{error}");
}

#[test]
fn a_journal_of_format_1_that_carries_an_id_is_refused_and_left_as_it_is() {
	let dir = tempfile::tempdir().unwrap();
	let mut journal = Journal::new(
		Scope::All,
		1,
		vec![Step::pending(Kind::ApiKey, "ci", None)],
		Vec::new(),
	);
	journal.version = 1;
	journal.save(dir.path()).unwrap();
	let secrets = br#"{"api-key:ci":"kept"}"#;
	std::fs::write(dir.path().join("secrets.json"), secrets).unwrap();
	let before = std::fs::read(dir.path().join("journal.json")).unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("has an id in a format 1 journal"), "{error}");
	assert_eq!(
		std::fs::read(dir.path().join("journal.json")).unwrap(),
		before
	);
	assert_eq!(
		std::fs::read(dir.path().join("secrets.json")).unwrap(),
		secrets
	);
}

#[test]
fn only_a_version_7_id_of_the_rfc_variant_is_accepted() {
	let dir = tempfile::tempdir().unwrap();
	let ok = Step::pending(Kind::ApiKey, "ci", None);
	Journal::new(Scope::All, 1, vec![ok], Vec::new())
		.save(dir.path())
		.unwrap();
	assert!(Journal::load(dir.path()).unwrap().is_some());
	// Version nibble 7, variant bits 0b00 (reserved for NCS).
	let mut odd = Step::pending(Kind::ApiKey, "ci", None);
	odd.id = Some("01900000-0000-7000-0000-000000000001".parse().unwrap());
	Journal::new(Scope::All, 1, vec![odd], Vec::new())
		.save(dir.path())
		.unwrap();
	let error = Journal::load(dir.path()).unwrap_err();
	assert!(error.contains("no valid id"), "{error}");
}

/// The journal and secrets a build before step ids left behind, written by
/// hand in `tests/contracts/testdata/rotate-v1`.
const FROZEN_JOURNAL: &str = include_str!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/contracts/testdata/rotate-v1/journal.json"
));
const FROZEN_SECRETS: &str = include_str!(concat!(
	env!("CARGO_MANIFEST_DIR"),
	"/tests/contracts/testdata/rotate-v1/secrets.json"
));

/// An output the reader has already hung up on.
struct Closed;

impl std::io::Write for Closed {
	fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
		Err(std::io::Error::other("closed"))
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

fn options() -> super::super::Options {
	super::super::Options {
		yes: true,
		json: true,
		now: 1_900_000_000,
		scope: Scope::All,
	}
}

/// A run that cannot print its result has advanced the journal of format 1
/// and written nothing else in the new format; the next run finishes with
/// the secret that was kept.
#[test]
fn a_format_1_run_stays_in_format_1_after_it_has_written_and_is_finished_later() {
	use super::fixture::{rotate_dir, run, server};
	let server = server();
	let dir = rotate_dir(&server);
	std::fs::create_dir_all(&dir).unwrap();
	std::fs::write(dir.join("journal.json"), FROZEN_JOURNAL).unwrap();
	std::fs::write(dir.join("secrets.json"), FROZEN_SECRETS).unwrap();
	let ran = super::super::execute(
		&server.config,
		options(),
		&mut Closed,
		&mut Vec::<u8>::new(),
		|_: &crate::config::Config, _: crate::cli::stack::StackAction| {
			std::process::ExitCode::SUCCESS
		},
	);
	assert_eq!(ran, std::process::ExitCode::FAILURE);
	let text = std::fs::read_to_string(dir.join("journal.json")).unwrap();
	let journal: serde_json::Value = serde_json::from_str(&text).unwrap();
	assert_eq!(journal["version"], 1);
	assert_eq!(journal["steps"][0]["state"], "done");
	assert!(journal["steps"][0].get("id").is_none(), "{text}");
	assert_eq!(
		std::fs::read_to_string(dir.join("secrets.json")).unwrap(),
		FROZEN_SECRETS
	);
	let ran = run(&server.config, 1_900_000_060);
	assert_eq!(ran.code, std::process::ExitCode::SUCCESS, "{}", ran.status);
	let result: serde_json::Value = serde_json::from_str(&ran.out).unwrap();
	assert_eq!(result["resumed"], true);
	assert_eq!(result["secrets"][0]["secret"], "rotation-contract-secret");
}
