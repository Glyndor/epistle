use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;

use super::*;

fn owner() -> Owner {
	Owner::decide(0, Some((1234, 5678))).expect("root that drops has an owner")
}

#[test]
fn only_a_root_process_that_drops_to_another_user_has_an_owner() {
	assert!(Owner::decide(1000, Some((1234, 5678))).is_none());
	assert!(Owner::decide(0, None).is_none());
	assert!(Owner::decide(0, Some((0, 0))).is_none());
	assert_eq!((owner().uid, owner().gid), (1234, 5678));
}

fn opened(data: &Path) -> OwnedFd {
	open_data_dir(data).expect("open").expect("there")
}

/// A data directory with what an earlier start left: the server's own
/// names, and others beside them.
fn left_behind(data: &Path, files: &[&str]) {
	for file in files {
		let path = data.join(file);
		std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
		std::fs::write(path, b"x").expect("file");
	}
}

fn me(path: &Path) -> u32 {
	std::fs::metadata(path).expect("data").uid()
}

/// Where the descriptor of a change of owner points, inside `data`.
fn named(data: &Path, fd: BorrowedFd<'_>) -> String {
	let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).expect("path");
	path.strip_prefix(data.canonicalize().expect("resolved"))
		.expect("inside the data directory")
		.display()
		.to_string()
}

/// The hand-over of `data` as the user running the test, and the names it
/// changed.
fn handed(data: &Path) -> (Vec<String>, Handed) {
	let mut given = Vec::new();
	let root = opened(data);
	let done = hand_over(&owner(), root.as_fd(), data, me(data), |fd, uid, gid| {
		assert_eq!((uid, gid), (1234, 5678));
		given.push(named(data, fd));
		Ok(())
	})
	.expect("handed over");
	given.sort();
	(given, done)
}

const HELD: &str = "undo/pending/00000000000000000001-019a0000-0000-7000-8000-000000000000.held";

#[test]
fn only_the_names_the_server_writes_change_hands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(
		&data,
		&[
			".store.lock",
			"mail.toml",
			"dkim/operator-private.pem",
			"accounts/alice/new/mail.eml",
			"keys/tls.key",
			"evidence/operator.pem",
			"evidence/key.pk8",
			"evidence/chain/2026-12-26.jsonl",
			"undo/pending/notes.txt",
			HELD,
		],
	);

	let (given, done) = handed(&data);

	assert_eq!(
		given,
		[
			"",
			".store.lock",
			"accounts",
			"accounts/alice",
			"dkim",
			"evidence",
			"evidence/chain",
			"evidence/chain/2026-12-26.jsonl",
			"evidence/key.pk8",
			"keys",
			"undo",
			"undo/pending",
			HELD,
		]
	);
	assert_eq!(done.count, given.len());
	// One line for each folder where something was left, and no file named.
	assert_eq!(done.left.len(), 5, "{:?}", done.left);
	assert!(
		done.left
			.iter()
			.all(|line| !line.contains("notes.txt") && !line.contains("operator")),
		"{:?}",
		done.left
	);
}

#[test]
fn a_second_name_of_a_file_is_never_handed_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["spool/lock"]);
	let outside = dir.path().join("outside");
	std::fs::write(&outside, b"x").expect("file");
	std::fs::hard_link(&outside, data.join("domains.toml")).expect("hard link");

	let (given, done) = handed(&data);

	assert_eq!(given, ["", "spool", "spool/lock"]);
	assert_eq!(done.left.len(), 1, "{:?}", done.left);
}

#[test]
fn a_link_inside_the_data_directory_is_left_and_said_and_does_not_stop_the_start() {
	for link in [
		"spool",
		"evidence/chain",
		"domains.toml",
		".store.lock",
		"undo/lock",
	] {
		let dir = tempfile::tempdir().expect("tempdir");
		let data = dir.path().join("data");
		let outside = dir.path().join("outside");
		left_behind(&outside, &["new/held.eml", "lock"]);
		let path = data.join(link);
		std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
		std::os::unix::fs::symlink(&outside, &path).expect("link");

		real_places(opened(&data).as_fd(), &data).expect(link);
		let (given, done) = handed(&data);

		// Nothing through the link: `named` panics on anything outside.
		assert!(!given.contains(&link.to_string()), "{link}: {given:?}");
		let said: Vec<_> = done
			.left
			.iter()
			.filter(|line| line.contains("is a link"))
			.collect();
		assert_eq!(said.len(), 1, "{link}: {:?}", done.left);
		assert!(said[0].contains(&path.display().to_string()), "{said:?}");
	}
}

#[test]
fn mail_that_is_not_the_service_users_stops_the_start_with_the_command() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(
		&data,
		&[
			"accounts/alice/new/mail.eml",
			"accounts/alice/filter.sieve",
			"blobs/accounts/x",
			"spool/lock",
		],
	);
	let root = opened(&data);
	let me = me(&data);
	// Everything is the service user's: nothing to say.
	assert_eq!(
		foreign_mail(root.as_fd(), &data, me, "epistle:epistle").expect("looked"),
		None
	);

	let said = foreign_mail(root.as_fd(), &data, me + 1, "epistle:epistle")
		.expect("looked")
		.expect("foreign");

	// Two levels: alice, her new/ and filter, blobs/accounts and x.
	assert!(said.starts_with("5 entries"), "{said}");
	let command = format!("chown -R epistle:epistle {}`", data.display());
	assert!(said.contains(&command), "{said}");
}

#[test]
fn the_tenant_map_an_earlier_start_wrote_as_root_changes_hands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["suppression/tenants/map"]);

	let (given, _) = handed(&data);

	for name in [
		"suppression",
		"suppression/tenants",
		"suppression/tenants/map",
	] {
		assert!(given.contains(&name.to_string()), "{name}: {given:?}");
	}
}

#[test]
fn the_files_the_server_writes_as_root_in_an_account_folder_are_not_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(
		&data,
		&[
			"accounts/alice/account.id",
			"accounts/alice/.vacation.json",
			"accounts/alice/.vacation.lock",
		],
	);
	let me = me(&data);

	// The folder of alice is another's here, so it alone is counted.
	let said = foreign_mail(opened(&data).as_fd(), &data, me + 1, "epistle:epistle")
		.expect("looked")
		.expect("foreign");
	assert!(said.starts_with("1 entries"), "{said}");

	let (given, _) = handed(&data);
	for name in [
		"accounts/alice/account.id",
		"accounts/alice/.vacation.json",
		"accounts/alice/.vacation.lock",
	] {
		assert!(given.contains(&name.to_string()), "{name}: {given:?}");
	}
}

#[test]
fn an_operator_link_to_the_data_directory_is_followed_when_the_service_cannot_change_it() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir(dir.path().join("disk")).expect("disk");
	std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).expect("mode");
	std::os::unix::fs::symlink("disk", dir.path().join("data")).expect("link");
	let other = me(dir.path()) + 1;

	let real = follow_operator_link(&dir.path().join("data"), other, other).expect("followed");
	assert_eq!(real, dir.path().join("disk"));
	assert_eq!(
		follow_operator_link(&real, other, other).expect("not a link"),
		real
	);
	// The service user owns the link and its folder: theirs to point anywhere.
	let me = me(dir.path());
	follow_operator_link(&dir.path().join("data"), me, me).expect_err("theirs to change");
}

#[test]
fn who_could_replace_a_link() {
	let service = (1234, 5678);
	// Their own link, or their own folder.
	assert!(could_replace((0o755, 0, 0), 1234, service));
	assert!(could_replace((0o555, 1234, 0), 0, service));
	// A folder their group or anybody writes.
	assert!(could_replace((0o775, 0, 5678), 0, service));
	assert!(could_replace((0o777, 0, 0), 0, service));
	// Not in a sticky one, nor where nothing lets them in.
	assert!(!could_replace((0o1777, 0, 0), 0, service));
	assert!(!could_replace((0o755, 0, 0), 0, service));
}

#[test]
fn a_fifo_or_a_socket_with_a_server_name_stops_the_start_and_is_not_handed_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &["spool/lock"]);
	let fifo = std::ffi::CString::new(data.join("domains.toml").into_os_string().into_vec())
		.expect("path");
	// SAFETY: `fifo` is a NUL-terminated string for the whole call.
	assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
	let _socket =
		std::os::unix::net::UnixListener::bind(data.join("accounts.toml")).expect("socket");

	assert!(real_places(opened(&data).as_fd(), &data).is_err());
	let (given, _) = handed(&data);

	assert_eq!(given, ["", "spool", "spool/lock"]);
}

#[test]
fn a_link_planted_while_the_hand_over_runs_is_not_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &[HELD]);
	let outside = dir.path().join("outside");
	left_behind(&outside, &[HELD.trim_start_matches("undo/")]);
	let mut given = Vec::new();

	let root = opened(&data);
	hand_over(&owner(), root.as_fd(), &data, me(&data), |fd, _, _| {
		let name = named(&data, fd);
		// Between the look at the folder and the change of what is in it,
		// the service user swaps the folder above for a link.
		if name == "undo/pending" {
			std::fs::rename(data.join("undo"), data.join("aside")).expect("aside");
			std::os::unix::fs::symlink(&outside, data.join("undo")).expect("link");
		}
		given.push(name);
		Ok(())
	})
	.expect("inside, wherever the names now lead");

	// The file of the folder that was opened, under the name it has now.
	assert!(
		given.contains(&HELD.replace("undo/", "aside/")),
		"{given:?}"
	);
}

#[test]
fn a_folder_on_another_device_is_neither_entered_nor_handed_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(&data, &[HELD, "spool/lock"]);
	let mut given = Vec::new();

	let root = opened(&data);
	let done = hand_over_on(
		&owner(),
		(root.as_fd(), &data),
		me(&data),
		|fd, _, _| {
			given.push(named(&data, fd));
			Ok(())
		},
		|folder, meta| meta.dev() + u64::from(folder == "spool"),
	)
	.expect("handed over");

	assert!(
		!given.iter().any(|name| name.starts_with("spool")),
		"{given:?}"
	);
	assert!(given.contains(&HELD.to_string()), "{given:?}");
	assert_eq!(done.left.len(), 1, "{:?}", done.left);
	assert!(done.left[0].contains("another device"), "{:?}", done.left);
}

#[test]
fn a_refused_change_of_owner_is_said_and_the_folder_is_noted() {
	let dir = tempfile::tempdir().expect("tempdir");
	left_behind(dir.path(), &["spool/lock"]);
	let root = opened(dir.path());
	let from = me(dir.path());
	for code in [libc::EPERM, libc::EROFS, libc::EOPNOTSUPP] {
		let done = hand_over(&owner(), root.as_fd(), dir.path(), from, |_, _, _| {
			Err(io::Error::from_raw_os_error(code))
		})
		.expect("the start goes on");
		assert_eq!((done.count, done.left.len()), (0, 3), "{:?}", done.left);
		assert_eq!(
			done.unowned,
			[dir.path().join(""), dir.path().join("spool")]
		);
	}
	hand_over(&owner(), root.as_fd(), dir.path(), from, |_, _, _| {
		Err(io::Error::from_raw_os_error(libc::EIO))
	})
	.expect_err("a failing disk still does");
}

#[test]
fn a_folder_the_service_cannot_write_stops_the_start_with_the_command() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	let folder = dir.path().join("spool");
	std::fs::create_dir(&folder).expect("folder");
	can_write(&owner(), std::slice::from_ref(&folder)).expect("writable");
	std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).expect("closed");
	let error = can_write(&owner(), std::slice::from_ref(&folder));
	std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).expect("open");
	let error = error
		.expect_err("this test must not run as root")
		.to_string();
	let command = format!("chown -R 1234:5678 {}", folder.display());
	assert!(error.contains(&command), "{error}");
}

#[test]
fn a_data_directory_that_is_a_link_is_refused_and_a_missing_one_is_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(
		open_data_dir(&dir.path().join("none"))
			.expect("absent")
			.is_none()
	);
	let link = dir.path().join("link");
	std::os::unix::fs::symlink(dir.path(), &link).expect("link");
	let error = open_data_dir(&link).expect_err("a link").to_string();
	assert!(error.contains("real directory"), "{error}");
}

#[test]
fn the_keys_of_each_domain_change_hands_and_other_keys_do_not() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	left_behind(
		&data,
		&[
			"dkim-s1.key",
			"keys/s1.pem",
			"keys/operator-tls.key",
			"keys/dkim/example.org/ed25519.pem",
			"keys/dkim/example.org/notes.txt",
			"dkim/example.org/rotation.json",
			"dkim/operator-private.pem",
		],
	);

	let (given, _) = handed(&data);

	for name in [
		"dkim-s1.key",
		"keys/s1.pem",
		"keys/dkim/example.org/ed25519.pem",
		"dkim/example.org/rotation.json",
	] {
		assert!(given.contains(&name.to_string()), "{name}: {given:?}");
	}
	for name in [
		"keys/operator-tls.key",
		"keys/dkim/example.org/notes.txt",
		"dkim/operator-private.pem",
	] {
		assert!(!given.contains(&name.to_string()), "{name}: {given:?}");
	}
}

#[test]
fn a_file_of_another_user_stays_theirs() {
	let dir = tempfile::tempdir().expect("tempdir");
	left_behind(dir.path(), &[".store.lock"]);

	let root = opened(dir.path());
	let done = hand_over(
		&owner(),
		root.as_fd(),
		dir.path(),
		me(dir.path()) + 1,
		|_, _, _| panic!("nothing belongs to the user that is replaced"),
	)
	.expect("handed over");

	assert_eq!(done, Handed::default());
}

#[test]
fn temporary_names_of_the_server_are_its_own_and_others_are_not() {
	use super::names::{FOLDERS, is};

	let in_folder = |folder: &str, name: &str| {
		let (_, writes) = FOLDERS
			.iter()
			.find(|(found, _)| *found == folder)
			.expect("folder");
		is(*writes, name)
	};
	let id = "019a0000-0000-7000-8000-000000000000";
	for (folder, name) in [
		("", format!(".domains.toml.{id}.tmp")),
		("", format!("api_keys.toml.{id}.tmp")),
		("", ".accounts.toml.lock".to_string()),
		("evidence", format!("key.{id}.tmp")),
		("acme", "renew.tmp".to_string()),
		("spool/tmp", format!("{id}.{id}.json")),
		("spool/new", format!("{id}.staged.eml")),
		(
			"mta-sts",
			".mta-sts-019a00000000700080000000000000ab.tmp".to_string(),
		),
	] {
		assert!(in_folder(folder, &name), "{folder} {name}");
	}
	for (folder, name) in [
		("", "tls.key".to_string()),
		("", "operator.tmp".to_string()),
		("dkim", "operator-private.pem".to_string()),
		("evidence/keys", "ca.pem".to_string()),
		("acme", "fullchain.pem".to_string()),
		("dns-publish", "notes.json".to_string()),
		("spool/new", "backup.eml".to_string()),
	] {
		assert!(!in_folder(folder, &name), "{folder} {name}");
	}
}

/// The hand-over to `owner` of a data directory whose `mounted` folder, with
/// all below it, is on another device.
fn mounted(owner: &Owner, data: &Path, mounted: &str) -> Handed {
	let root = opened(data);
	hand_over_on(
		owner,
		(root.as_fd(), data),
		me(data),
		|_, _, _| Ok(()),
		|folder, meta| meta.dev() + u64::from(folder.starts_with(mounted)),
	)
	.expect("handed over")
}

/// The user running the test, as the service user.
fn myself(path: &Path) -> Owner {
	let meta = std::fs::metadata(path).expect("data");
	Owner::decide(0, Some((meta.uid(), meta.gid()))).expect("this test must not run as root")
}

#[test]
fn a_spool_on_another_device_that_is_already_theirs_is_not_warned_about() {
	let dir = tempfile::tempdir().expect("tempdir");
	left_behind(dir.path(), &["spool/new/held", "spool/tmp/half"]);
	let done = mounted(&myself(dir.path()), dir.path(), "spool");
	assert!(done.left.is_empty(), "{:?}", done.left);
}

#[test]
fn a_folder_on_another_device_of_another_owner_is_warned_about_by_path() {
	let dir = tempfile::tempdir().expect("tempdir");
	left_behind(dir.path(), &["spool/lock"]);
	let mine = myself(dir.path());
	for (uid, gid) in [(1234, mine.gid), (mine.uid, 5678)] {
		let other = Owner::decide(0, Some((uid, gid))).expect("an owner");
		let done = mounted(&other, dir.path(), "spool");
		assert_eq!(done.left.len(), 1, "{:?}", done.left);
		let path = dir.path().join("spool").display().to_string();
		assert!(done.left[0].starts_with(&path), "{:?}", done.left);
	}
}

#[test]
fn a_mount_that_is_theirs_is_not_warned_about() {
	let dir = tempfile::tempdir().expect("tempdir");
	left_behind(dir.path(), &[HELD]);
	let done = mounted(&myself(dir.path()), dir.path(), "undo");
	assert!(done.left.is_empty(), "{:?}", done.left);
}

#[cfg(test)]
mod links;
#[cfg(test)]
mod moved;
#[cfg(test)]
mod names;
