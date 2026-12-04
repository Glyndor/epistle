//! Giving a setting that predates the identifier the one its account holds now.

use super::*;
use crate::directory_store::AccountId;

fn away() -> VacationSetting {
	VacationSetting {
		is_enabled: true,
		from_date: None,
		to_date: None,
		subject: Some("OOO".to_string()),
		text_body: Some("Away.".to_string()),
		html_body: None,
	}
}

fn bytes(dir: &Path, account: &str) -> Vec<u8> {
	fs::read(vacation_file(dir, account).expect("path")).expect("file")
}

#[test]
fn a_setting_without_an_identifier_gets_the_given_one_and_keeps_the_rest() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(dir.path(), "vac-fill-old", &away(), None).expect("write");
	let before = read_versioned(dir.path(), "vac-fill-old").expect("read");
	let id = AccountId::new();

	assert!(fill_account_id(dir.path(), "vac-fill-old", id).expect("fill"));
	let text = String::from_utf8(bytes(dir.path(), "vac-fill-old")).expect("utf8");
	assert!(text.contains(&format!("\"account_id\":\"{id}\"")), "{text}");
	let after = read_versioned(dir.path(), "vac-fill-old").expect("read");
	assert_eq!(after, before, "the setting and its state are the same");

	assert!(!fill_account_id(dir.path(), "vac-fill-old", AccountId::new()).expect("again"));
	assert_eq!(
		String::from_utf8(bytes(dir.path(), "vac-fill-old")).expect("utf8"),
		text
	);
}

#[test]
fn a_setting_that_already_has_an_identifier_is_not_touched() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_as(dir.path(), "vac-fill-held", &away(), Some(AccountId::new())).expect("write");
	let written = bytes(dir.path(), "vac-fill-held");
	assert!(!fill_account_id(dir.path(), "vac-fill-held", AccountId::new()).expect("fill"));
	assert_eq!(bytes(dir.path(), "vac-fill-held"), written);
}

#[test]
fn an_account_without_a_setting_gets_no_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(!fill_account_id(dir.path(), "vac-fill-none", AccountId::new()).expect("fill"));
	assert!(!dir.path().join("accounts").join("vac-fill-none").exists());
}
