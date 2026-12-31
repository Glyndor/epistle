//! `epistle app-password set` on a label the account does not hold: refused
//! before anything is written.

use crate::cli::app::passwords::tests::*;

#[test]
fn set_refuses_an_unknown_label_and_leaves_the_store_unchanged() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(
		dir.path().join("accounts.toml"),
		"[[accounts]]\nname = \"alice\"\naddresses = [\"alice@example.org\"]\npassword_hash = \"stub\"\n",
	)
	.expect("accounts.toml");
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		dir.path().display()
	))
	.expect("config parses");
	assert_eq!(
		create(
			&config,
			"alice",
			"phone",
			None,
			None,
			None,
			None,
			None,
			false,
			&mut Vec::new(),
		),
		ExitCode::SUCCESS
	);
	let store_file = dir.path().join("app_passwords.toml");
	let before = std::fs::read(&store_file).expect("store exists");
	let code = crate::cli::app::passwords::set::set(
		&config,
		("alice", "ghost"),
		"imaps",
		false,
		&mut Vec::new(),
	);
	assert_eq!(code, ExitCode::from(2));
	assert_eq!(std::fs::read(&store_file).expect("store exists"), before);
}
