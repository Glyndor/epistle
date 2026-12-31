//! `epistle search` on, off, status and rebuild, against a data directory.

use super::*;

fn crypto() -> MessageCrypto {
	MessageCrypto::for_test(&crate::test_support::fixtures::bytes::<32>())
}

/// A data directory holding the account `alice`.
fn data_dir() -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("account");
	dir
}

fn act(dir: &Path, enabled: bool, action: Action) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = run(dir, &crypto(), enabled, action, &mut out);
	(code, String::from_utf8(out).expect("utf8"))
}

fn status(dir: &Path) -> serde_json::Value {
	let action = Action::Status {
		account: Some("alice".into()),
		json: true,
	};
	let (code, out) = act(dir, true, action);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	serde_json::from_str::<serde_json::Value>(&out).expect("json")[0].clone()
}

#[test]
fn on_then_status_shows_the_account_enabled_with_nothing_behind() {
	let dir = data_dir();
	crate::search::set_enabled(true);
	let (code, _) = act(
		dir.path(),
		true,
		Action::On {
			account: "alice".into(),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::SUCCESS);
	let row = status(dir.path());
	assert_eq!(row["account"], "alice");
	assert_eq!(row["enabled"], true);
	assert_eq!(row["behind"], 0);
	assert_eq!(row["needs_rebuild"], false);
}

#[test]
fn on_as_json_prints_one_saved_result() {
	let dir = data_dir();
	crate::search::set_enabled(true);
	let (code, _) = act(
		dir.path(),
		true,
		Action::Off {
			account: "alice".into(),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::SUCCESS);
	let action = Action::On {
		account: "alice".into(),
		json: true,
	};
	let (code, out) = act(dir.path(), true, action);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	let value: serde_json::Value = serde_json::from_str(&out).expect("json");
	assert_eq!(value["result"], "saved");
	assert_eq!(value["action"], "on");
	assert_eq!(value["account"], "alice");
	assert_eq!(value["enabled"], true);
}

#[test]
fn off_disables_the_account_and_status_says_so() {
	let dir = data_dir();
	crate::search::set_enabled(true);
	let (code, _) = act(
		dir.path(),
		true,
		Action::Off {
			account: "alice".into(),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(status(dir.path())["enabled"], false);
}

#[test]
fn a_rebuild_is_refused_while_the_index_is_off_and_then_starts_once() {
	let dir = data_dir();
	crate::search::set_enabled(true);
	let rebuild = || Action::Rebuild {
		account: "alice".into(),
		json: false,
	};
	let (code, out) = act(dir.path(), false, rebuild());
	assert_eq!(code, ExitCode::FAILURE);
	assert!(out.contains("index is off"), "{out}");
	let (code, out) = act(dir.path(), true, rebuild());
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	assert!(out.starts_with("rebuild started, job"), "{out}");
	let (code, out) = act(dir.path(), true, rebuild());
	assert_eq!(code, ExitCode::FAILURE);
	assert!(out.contains("already running"), "{out}");
}

#[test]
fn an_unknown_account_is_refused_by_every_action() {
	let dir = data_dir();
	let name = "../escape".to_string();
	let (code, _) = act(
		dir.path(),
		true,
		Action::On {
			account: name.clone(),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::FAILURE);
	let (code, _) = act(
		dir.path(),
		true,
		Action::Status {
			account: Some(name),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::FAILURE);
}

#[test]
fn turning_on_an_account_without_a_directory_is_refused_and_creates_nothing() {
	let dir = data_dir();
	crate::search::set_enabled(true);
	let (code, out) = act(
		dir.path(),
		true,
		Action::On {
			account: "bob".into(),
			json: false,
		},
	);
	assert_eq!(code, ExitCode::FAILURE);
	assert_eq!(out, "error: unknown account bob\n");
	assert!(!dir.path().join("accounts").join("bob").exists());
}

#[test]
fn a_name_that_leaves_the_accounts_folder_is_refused_and_nothing_is_touched() {
	let dir = data_dir();
	std::fs::create_dir_all(dir.path().join("escape")).expect("outside");
	let account = || "../escape".to_string();
	for action in [
		Action::Off {
			account: account(),
			json: false,
		},
		Action::Rebuild {
			account: account(),
			json: false,
		},
	] {
		let (code, out) = act(dir.path(), true, action);
		assert_eq!(code, ExitCode::FAILURE, "{out}");
	}
	let outside = std::fs::read_dir(dir.path().join("escape")).expect("outside");
	assert_eq!(outside.count(), 0);
}

#[test]
fn turned_on_while_the_index_is_off_it_is_still_reported_off() {
	let dir = data_dir();
	let on = Action::On {
		account: "alice".into(),
		json: false,
	};
	let (code, out) = act(dir.path(), false, on);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	let status = Action::Status {
		account: Some("alice".into()),
		json: true,
	};
	let (code, out) = act(dir.path(), false, status);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	let rows: serde_json::Value = serde_json::from_str(&out).expect("json");
	assert_eq!(rows[0]["enabled"], false);
}
