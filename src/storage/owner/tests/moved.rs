use super::*;

const FOLDER: &str = "accounts/by-id/0190f0a4-7e2b-7c31-9d44-1f2a3b4c5d6e";

/// The account alice after its move: its folder, and its name linking to it.
fn moved_account(data: &Path, files: &[&str]) {
	left_behind(data, &["accounts/by-id/.by-id"]);
	for file in files {
		left_behind(data, &[&format!("{FOLDER}/{file}")]);
	}
	let folder = FOLDER.trim_start_matches("accounts/");
	std::os::unix::fs::symlink(folder, data.join("accounts/alice")).expect("name");
}

#[test]
fn what_a_moved_account_holds_is_counted_as_foreign_mail() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	moved_account(&data, &["account.id", "new/mail.eml"]);

	let said = foreign_mail(
		opened(&data).as_fd(),
		&data,
		me(&data) + 1,
		"epistle:epistle",
	)
	.expect("looked")
	.expect("foreign");

	// by-id, its mark, the account folder and its new/.
	assert!(said.starts_with("4 entries"), "{said}");
}

#[test]
fn the_files_of_a_moved_account_change_hands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let files = ["account.id", ".vacation.json", ".vacation.lock"];
	moved_account(&data, &files);

	let (given, _) = handed(&data);

	for file in files {
		let name = format!("{FOLDER}/{file}");
		assert!(given.contains(&name), "{name}: {given:?}");
	}
}
