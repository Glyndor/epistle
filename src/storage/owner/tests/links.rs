use super::*;

#[test]
fn a_spool_that_is_a_file_and_a_lock_that_is_a_folder_are_refused_with_their_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["spool"]);
	let error = real_places(opened(&data).as_fd(), &data)
		.expect_err("a spool that is a file")
		.to_string();
	assert!(error.contains("spool must be a folder"), "{error}");

	std::fs::remove_file(data.join("spool")).expect("removed");
	left_behind(&data, &["spool/new/x"]);
	std::fs::create_dir_all(data.join("spool/lock")).expect("lock folder");
	let error = real_places(opened(&data).as_fd(), &data)
		.expect_err("a lock that is a folder")
		.to_string();
	assert!(error.contains("spool/lock must be a file"), "{error}");
}

#[test]
fn an_accounts_link_is_not_entered_by_the_hand_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &[".store.lock"]);
	let outside = dir.path().join("outside");
	left_behind(&outside, &["alice/new/mail.eml"]);
	std::os::unix::fs::symlink(&outside, data.join("accounts")).expect("link");

	let (given, done) = handed(&data);

	assert!(
		!given.iter().any(|name| name.starts_with("accounts")),
		"{given:?}"
	);
	assert!(
		done.left.iter().any(
			|line| line.contains("accounts") && line.contains("is a link and was not followed")
		),
		"{done:?}"
	);
}

#[test]
fn a_data_directory_that_links_to_itself_is_a_chain_too_long() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::os::unix::fs::symlink("data", &data).expect("self link");

	let error = follow_operator_link(&data, 1234, 5678)
		.expect_err("a link to itself")
		.to_string();
	assert!(error.contains("chain of links too long"), "{error}");
}

#[test]
fn a_data_directory_that_is_a_regular_file_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::write(&data, b"x").expect("file");

	let error = open_data_dir(&data).expect_err("a file").to_string();
	assert!(error.contains("real directory"), "{error}");
}

#[test]
fn a_link_in_an_account_folder_is_not_counted_as_foreign_mail() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["accounts/alice/new/mail.eml"]);
	let mail = data.join("accounts/alice/new/mail.eml");
	let link = data.join("accounts/alice/link");
	std::os::unix::fs::symlink(&mail, &link).expect("link");
	// Owning a link of another user needs root; without it there is nothing to test.
	if std::os::unix::fs::lchown(&link, Some(9999), Some(9999)).is_err() {
		return;
	}
	// Everything the service user owns, the link excepted, so only the link is other.
	for path in [
		data.as_path(),
		&data.join("accounts"),
		&data.join("accounts/alice"),
		&data.join("accounts/alice/new"),
		&mail,
	] {
		std::os::unix::fs::chown(path, Some(1234), Some(5678)).expect("chown");
	}

	let root = opened(&data);
	let counted = foreign_mail(root.as_fd(), &data, 1234, "epistle:epistle").expect("walked");

	assert!(counted.is_none(), "{counted:?}");
}
