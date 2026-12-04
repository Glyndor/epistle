use super::*;
use crate::directory_store::AccountId;
use crate::imap::mailbox;

const ACCOUNT: &str = "alice@example.org";

fn account() -> (tempfile::TempDir, std::path::PathBuf) {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	mailbox::ensure_defaults(&data, ACCOUNT).expect("defaults");
	(dir, data)
}

fn file(data: &std::path::Path) -> std::path::PathBuf {
	data.join("accounts").join(ACCOUNT).join(".roles")
}

fn give_id(data: &std::path::Path, id: AccountId) {
	std::fs::write(
		data.join("accounts").join(ACCOUNT).join("account.id"),
		format!("{id}\n"),
	)
	.expect("marker");
}

#[test]
fn the_identifier_is_written_beside_the_roles_and_an_older_reader_skips_it() {
	let (_dir, data) = account();
	let id = AccountId::new();
	give_id(&data, id);
	mailbox::create(&data, ACCOUNT, "Correo no deseado").expect("create");
	set(&data, ACCOUNT, Role::Junk, "Correo no deseado").expect("set");
	let text = std::fs::read_to_string(file(&data)).expect("file");
	assert!(text.contains(&format!("account-id\t{id}\n")), "{text}");
	assert!(text.contains("junk\tCorreo no deseado\n"), "{text}");
	// A release that parses lines as `role<TAB>mailbox` finds no role in the
	// identifier line and moves on.
	assert_eq!(Role::parse("account-id"), None);
	let roles = Roles::load(&data, ACCOUNT);
	assert_eq!(roles.recorded(Role::Junk), Some("Correo no deseado"));
	assert_eq!(roles.iter().count(), 1);
}

#[test]
fn an_account_with_no_identifier_writes_none_and_an_old_file_reads_as_before() {
	let (_dir, data) = account();
	mailbox::create(&data, ACCOUNT, "Mine").expect("create");
	set(&data, ACCOUNT, Role::Archive, "Mine").expect("set");
	let text = std::fs::read_to_string(file(&data)).expect("file");
	assert!(!text.contains("account-id"), "{text}");
	// The account gets an identifier later: the file it already has is read.
	give_id(&data, AccountId::new());
	assert_eq!(
		Roles::load(&data, ACCOUNT).recorded(Role::Archive),
		Some("Mine")
	);
}

#[test]
fn a_name_that_changed_owner_does_not_inherit_the_roles() {
	let (_dir, data) = account();
	give_id(&data, AccountId::new());
	mailbox::create(&data, ACCOUNT, "Mine").expect("create");
	set(&data, ACCOUNT, Role::Trash, "Mine").expect("set");
	assert_eq!(
		Roles::load(&data, ACCOUNT).recorded(Role::Trash),
		Some("Mine")
	);
	// The directory now belongs to an account with another identifier.
	let next = AccountId::new();
	give_id(&data, next);
	let roles = Roles::load(&data, ACCOUNT);
	assert_eq!(roles, Roles::default());
	assert_eq!(roles.attribute("Trash"), "\\Trash");
	// The next record starts from nothing and names the new owner.
	mailbox::create(&data, ACCOUNT, "Other").expect("create");
	set(&data, ACCOUNT, Role::Sent, "Other").expect("set");
	let roles = Roles::load(&data, ACCOUNT);
	assert_eq!(roles.recorded(Role::Sent), Some("Other"));
	assert_eq!(roles.recorded(Role::Trash), None);
	let text = std::fs::read_to_string(file(&data)).expect("file");
	assert!(text.contains(&format!("account-id\t{next}\n")), "{text}");
}

#[test]
fn a_line_that_is_not_an_identifier_is_ignored() {
	let (_dir, data) = account();
	give_id(&data, AccountId::new());
	std::fs::write(file(&data), "account-id\tnot-an-id\njunk\tJunk\n").expect("write");
	assert_eq!(
		Roles::load(&data, ACCOUNT).recorded(Role::Junk),
		Some("Junk")
	);
}
