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
fn a_journal_of_format_1_without_a_collision_is_continued() {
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
