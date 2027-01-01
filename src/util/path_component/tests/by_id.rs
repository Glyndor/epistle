use super::*;

/// On a disk that tells case apart, `By-Id` beside the container is a folder
/// of its own.
#[test]
fn a_name_that_differs_from_the_container_in_case_is_an_account() {
	let guard = tempfile::tempdir().expect("tempdir");
	let data = guard.path().canonicalize().expect("canonical");
	let accounts = data.join("accounts");
	std::fs::create_dir_all(accounts.join("by-id")).expect("container");
	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	// A disk that folds case has one directory under both spellings.
	if std::fs::symlink_metadata(accounts.join("By-Id")).is_ok() {
		return;
	}
	std::fs::create_dir(accounts.join("By-Id")).expect("folder");

	let root = AccountName::new("By-Id").expect("name").root(&data);
	assert!(root.expect("root").as_path().ends_with("accounts/By-Id"));
	let listed = account_folders(&data, &accounts).expect("listed");
	assert!(format!("{listed:?}").contains("By-Id"), "{listed:?}");
}

#[test]
fn a_link_to_another_identifier_than_the_one_held_is_not_served() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let accounts = data.join("accounts");
	let (held, other) = (
		"00000000-0000-7000-8000-000000000001",
		"00000000-0000-7000-8000-000000000002",
	);
	std::fs::create_dir_all(accounts.join("by-id").join(other)).expect("folder");
	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	std::os::unix::fs::symlink(format!("by-id/{other}"), accounts.join("alice")).expect("link");
	hold_identifiers(&data, [("alice".to_string(), held.to_string())].into_iter());

	let served = served_folders(&data, &accounts).expect("listed");

	assert!(served.iter().all(|(name, _)| name != "alice"), "{served:?}");
	let refused = account_directory(&accounts, "alice").expect_err("refused");
	assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn a_link_of_a_name_nothing_holds_is_not_served() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let accounts = data.join("accounts");
	let other = "00000000-0000-7000-8000-000000000002";
	std::fs::create_dir_all(accounts.join("by-id").join(other)).expect("folder");
	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	// The target exists, so that following the link would serve it.
	std::fs::create_dir(accounts.join("by-id/not-a-uuid")).expect("folder");
	std::os::unix::fs::symlink(format!("by-id/{other}"), accounts.join("bob")).expect("link");
	std::os::unix::fs::symlink("by-id/not-a-uuid", accounts.join("carol")).expect("link");
	let held = "00000000-0000-7000-8000-000000000001";
	hold_identifiers(&data, [("alice".to_string(), held.to_string())].into_iter());

	let refused = account_directory(&accounts, "bob").expect_err("bob");
	assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
	account_directory(&accounts, "carol").expect_err("carol");
}

#[test]
fn identifiers_given_before_accounts_exists_still_judge_it_as_a_link() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let (held, other) = (
		"00000000-0000-7000-8000-000000000003",
		"00000000-0000-7000-8000-000000000004",
	);
	let ids = ["alice", "bob"].map(|name| (name.to_string(), held.to_string()));
	hold_identifiers(&data, ids.into_iter());

	let elsewhere = data.join("elsewhere");
	std::fs::create_dir_all(elsewhere.join("by-id").join(held)).expect("folder");
	std::fs::create_dir_all(elsewhere.join("by-id").join(other)).expect("folder");
	std::fs::write(elsewhere.join("by-id/.by-id"), "").expect("mark");
	std::os::unix::fs::symlink(&elsewhere, data.join("accounts")).expect("accounts");
	std::os::unix::fs::symlink(format!("by-id/{held}"), elsewhere.join("alice")).expect("own");
	std::os::unix::fs::symlink(format!("by-id/{other}"), elsewhere.join("bob")).expect("other");

	let own = AccountName::new("alice").expect("name").root(&data);
	assert!(own.expect("served").as_path().ends_with(held));
	let refused = AccountName::new("bob").expect("name").root(&data);
	assert_eq!(
		refused.expect_err("refused").kind(),
		std::io::ErrorKind::PermissionDenied
	);
}

#[test]
fn a_process_that_holds_identifiers_refuses_a_link_it_cannot_judge() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let accounts = data.join("accounts");
	std::fs::create_dir_all(&accounts).expect("accounts");
	let id = "00000000-0000-7000-8000-000000000005";
	let mut held = std::collections::HashMap::new();
	assert!(!crate::util::path_component::by_id::refuses(
		&held, &accounts, "alice", id
	));

	let ids = [("alice".to_string(), id.to_string())];
	held.insert(data.join("another"), ids.into_iter().collect());

	assert!(crate::util::path_component::by_id::refuses(
		&held, &accounts, "alice", id
	));
}
