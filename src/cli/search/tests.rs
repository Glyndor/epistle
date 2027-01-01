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

/// Writes the identifier file of `alice`, as the directory store does.
fn write_identifier(dir: &Path) {
	let marker = dir.join("accounts").join("alice").join("account.id");
	let id = crate::directory_store::AccountId::new();
	std::fs::write(marker, format!("{id}\n")).expect("identifier");
}

#[test]
fn an_account_without_its_identifier_is_waiting_and_not_damaged() {
	let dir = data_dir();
	let row = status(dir.path());
	assert_eq!(row["damaged"], false, "{row}");
	assert_eq!(row["indexed"], false, "{row}");
	assert_eq!(row["waiting"], true, "{row}");
	assert_eq!(row["messages"], 0, "{row}");
	assert!(row["error"].is_null(), "{row}");

	let text = Action::Status {
		account: Some("alice".into()),
		json: false,
	};
	let (code, out) = act(dir.path(), true, text);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	assert!(
		out.contains("waiting for the account's identifier"),
		"{out}"
	);
	assert!(out.contains("damaged false"), "{out}");
}

#[test]
fn an_account_with_its_identifier_is_not_waiting() {
	let dir = data_dir();
	write_identifier(dir.path());
	let row = status(dir.path());
	assert_eq!(row["waiting"], false, "{row}");
	assert_eq!(row["damaged"], false, "{row}");
}

#[test]
fn a_really_damaged_index_stays_damaged_and_is_not_waiting() {
	let dir = data_dir();
	write_identifier(dir.path());
	let index = dir
		.path()
		.join("accounts")
		.join("alice")
		.join(".search-index");
	std::fs::create_dir_all(&index).expect("index");
	std::fs::write(index.join("segment-00000001.seg"), b"not a segment").expect("segment");
	let row = status(dir.path());
	assert_eq!(row["damaged"], true, "{row}");
	assert_eq!(row["waiting"], false, "{row}");
	assert!(row["error"].as_str().is_some(), "{row}");
}

#[test]
fn an_identifier_file_with_no_identifier_is_not_waiting() {
	let dir = data_dir();
	std::fs::write(
		dir.path().join("accounts").join("alice").join("account.id"),
		"not an identifier\n",
	)
	.expect("marker");
	let row = status(dir.path());
	assert_eq!(row["waiting"], false, "{row}");
	assert_eq!(row["damaged"], true, "{row}");
	assert!(row["error"].as_str().is_some(), "{row}");
}

#[test]
fn a_missing_key_is_not_damaged_and_says_why() {
	let dir = data_dir();
	write_identifier(dir.path());
	let keyless = MessageCrypto::for_test_keyless();
	let status_of = |json: bool| {
		let action = Action::Status {
			account: Some("alice".into()),
			json,
		};
		let mut out = Vec::new();
		let code = run(dir.path(), &keyless, true, action, &mut out);
		(code, String::from_utf8(out).expect("utf8"))
	};
	let (code, out) = status_of(true);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	let row = serde_json::from_str::<serde_json::Value>(&out).expect("json")[0].clone();
	assert_eq!(row["damaged"], false, "{row}");
	assert_eq!(row["indexed"], false, "{row}");
	assert_eq!(row["waiting"], false, "{row}");
	assert!(
		row["error"]
			.as_str()
			.is_some_and(|text| text.contains("no encryption key is loaded")),
		"{row}"
	);

	let (code, out) = status_of(false);
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	assert!(
		out.contains("cannot be used: no encryption key is loaded"),
		"{out}"
	);
	assert!(out.contains("damaged false"), "{out}");
	assert!(!out.contains("waiting for"), "{out}");
}

fn write_segment(dir: &Path) {
	let index = dir.join("accounts").join("alice").join(".search-index");
	std::fs::create_dir_all(&index).expect("index");
	std::fs::write(index.join("segment-00000001.seg"), b"not a segment").expect("segment");
}

#[test]
fn an_account_with_an_index_and_no_key_still_says_it_has_one() {
	let dir = data_dir();
	write_identifier(dir.path());
	write_segment(dir.path());
	let keyless = MessageCrypto::for_test_keyless();
	let action = Action::Status {
		account: Some("alice".into()),
		json: true,
	};
	let mut out = Vec::new();
	let code = run(dir.path(), &keyless, true, action, &mut out);
	let out = String::from_utf8(out).expect("utf8");
	assert_eq!(code, ExitCode::SUCCESS, "{out}");
	let row = serde_json::from_str::<serde_json::Value>(&out).expect("json")[0].clone();
	assert_eq!(row["indexed"], true, "{row}");
	assert_eq!(row["damaged"], false, "{row}");
	assert_eq!(row["waiting"], false, "{row}");
	assert!(row["error"].as_str().is_some(), "{row}");
}

#[test]
fn an_account_with_an_index_and_no_identifier_is_waiting_and_indexed() {
	let dir = data_dir();
	write_segment(dir.path());
	let row = status(dir.path());
	assert_eq!(row["indexed"], true, "{row}");
	assert_eq!(row["waiting"], true, "{row}");
	assert_eq!(row["damaged"], false, "{row}");
}

#[test]
fn an_identifier_that_is_a_directory_is_damaged_and_not_waiting() {
	let dir = data_dir();
	std::fs::create_dir_all(dir.path().join("accounts").join("alice").join("account.id"))
		.expect("marker dir");
	let row = status(dir.path());
	assert_eq!(row["damaged"], true, "{row}");
	assert_eq!(row["waiting"], false, "{row}");
	assert!(row["error"].as_str().is_some(), "{row}");
}
