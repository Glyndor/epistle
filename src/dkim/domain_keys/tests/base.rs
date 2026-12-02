//! A domain's key files: made once, never replaced, never shared.

use super::*;

const NOW: u64 = 20_000 * 86_400 + 5;

fn public(file: &Path) -> String {
	let signer = Signer::load("x", file).expect("the key loads");
	signer.dns_record_value()
}

/// The day the file was written, read back from the file system.
fn file_day(file: &Path) -> u64 {
	let modified = std::fs::metadata(file)
		.expect("meta")
		.modified()
		.expect("mtime");
	modified
		.duration_since(std::time::UNIX_EPOCH)
		.expect("after the epoch")
		.as_secs()
		/ 86_400
}

#[test]
fn a_domain_gets_an_ed25519_key_and_names_its_selector_after_the_day() {
	let dir = tempfile::tempdir().expect("dir");
	let (keys, created) = ensure(dir.path(), "Example.org", false, NOW, &[]).expect("keys");
	assert_eq!(keys.selector, format!("own{}", file_day(&keys.key_file)));
	assert_eq!(
		keys.key_file,
		dir.path().join("keys/dkim/example.org/ed25519.pem")
	);
	assert_eq!(created, vec![keys.key_file.clone()]);
	assert!(keys.rsa.is_none());
	public(&keys.key_file);
}

#[test]
fn dual_signing_adds_an_rsa_key_under_its_own_selector() {
	let dir = tempfile::tempdir().expect("dir");
	let (keys, created) = ensure(dir.path(), "example.org", true, NOW, &[]).expect("keys");
	let (selector, file) = keys.rsa.expect("an rsa key");
	assert_eq!(selector, format!("ownrsa{}", file_day(&file)));
	assert_eq!(file, dir.path().join("keys/dkim/example.org/rsa.pem"));
	assert_eq!(created.len(), 2);
	crate::dkim::rsa_record_value(&file).expect("the rsa key loads");
}

#[test]
fn two_domains_never_get_the_same_key() {
	let dir = tempfile::tempdir().expect("dir");
	let (a, _) = ensure(dir.path(), "a.example", false, NOW, &[]).expect("a");
	let (b, _) = ensure(dir.path(), "b.example", false, NOW, &[]).expect("b");
	assert_ne!(public(&a.key_file), public(&b.key_file));
}

#[test]
fn running_it_again_keeps_the_key_and_the_selector() {
	let dir = tempfile::tempdir().expect("dir");
	let (first, _) = ensure(dir.path(), "example.org", false, NOW, &[]).expect("first");
	let before = public(&first.key_file);
	// A later day: the file decides the selector, not the clock.
	let (again, created) =
		ensure(dir.path(), "example.org", false, NOW + 9 * 86_400, &[]).expect("again");
	assert_eq!(again, first);
	assert!(created.is_empty(), "nothing is written the second time");
	assert_eq!(public(&again.key_file), before);
}

#[test]
fn a_key_file_that_does_not_load_is_never_replaced() {
	let dir = tempfile::tempdir().expect("dir");
	let target = dir.path().join("keys/dkim/example.org");
	std::fs::create_dir_all(&target).expect("dir");
	std::fs::write(target.join("ed25519.pem"), "not a key").expect("write");
	let error = ensure(dir.path(), "example.org", false, NOW, &[]).expect_err("refused");
	assert!(error.contains("does not load"), "{error}");
	assert_eq!(
		std::fs::read_to_string(target.join("ed25519.pem")).expect("read"),
		"not a key"
	);
}

#[test]
fn a_name_that_could_leave_the_key_directory_is_refused() {
	let dir = tempfile::tempdir().expect("dir");
	for name in ["../escape", "a/b", "", ".hidden", "a..b", "a b"] {
		assert!(
			key_dir(dir.path(), name).is_err(),
			"{name:?} must be refused"
		);
	}
	assert!(key_dir(dir.path(), "xn--e1afmkfd.example").is_ok());
}

#[cfg(unix)]
#[test]
fn the_key_and_its_directory_are_private() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("dir");
	let (keys, _) = ensure(dir.path(), "example.org", false, NOW, &[]).expect("keys");
	let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
	assert_eq!(mode(&keys.key_file), 0o600);
	assert_eq!(mode(keys.key_file.parent().expect("dir")), 0o700);
}

#[test]
fn removing_what_was_created_leaves_a_file_that_was_there() {
	let dir = tempfile::tempdir().expect("dir");
	let (keys, created) = ensure(dir.path(), "example.org", false, NOW, &[]).expect("keys");
	remove(&created);
	assert!(!keys.key_file.exists());
	let (keys, _) = ensure(dir.path(), "example.org", false, NOW, &[]).expect("keys");
	remove(&[]);
	assert!(keys.key_file.exists());
}

#[test]
fn runs_that_race_for_one_domain_end_with_one_key_and_never_replace_it() {
	let dir = tempfile::tempdir().expect("dir");
	let data = dir.path().to_path_buf();
	let results: Vec<_> = (0..8)
		.map(|_| {
			let data = data.clone();
			std::thread::spawn(move || ensure(&data, "example.org", false, NOW, &[]).expect("keys"))
		})
		.collect::<Vec<_>>()
		.into_iter()
		.map(|handle| handle.join().expect("thread"))
		.collect();
	let made: usize = results.iter().map(|(_, created)| created.len()).sum();
	assert_eq!(made, 1, "exactly one run installed the key");
	let key = public(&results[0].0.key_file);
	assert!(
		results
			.iter()
			.all(|(keys, _)| public(&keys.key_file) == key)
	);
}

#[test]
fn an_installed_key_is_never_replaced_by_a_run_that_found_the_path_empty() {
	let dir = tempfile::tempdir().expect("dir");
	let path = dir.path().join("ed25519.pem");
	assert_eq!(install_new(&path, "first"), Ok(true));
	assert_eq!(install_new(&path, "second"), Ok(false));
	assert_eq!(std::fs::read_to_string(&path).expect("read"), "first");
	let leftovers = std::fs::read_dir(dir.path()).expect("dir").count();
	assert_eq!(leftovers, 1, "no staged copy is left behind");
}

#[test]
fn the_directory_is_synced_after_the_link_and_the_removal_before_the_key_counts_as_installed() {
	let dir = tempfile::tempdir().expect("dir");
	let path = dir.path().join("ed25519.pem");
	let synced = std::cell::RefCell::new(Vec::new());
	let outcome = install_new_with(&path, "pem", |d| {
		// By the time the directory is synced the final name exists and the
		// staged one is gone: the sync covers both operations.
		let names: Vec<_> = std::fs::read_dir(d)
			.unwrap()
			.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
			.collect();
		synced.borrow_mut().push(names);
		Ok(())
	});
	assert_eq!(outcome, Ok(true));
	let synced = synced.into_inner();
	assert_eq!(synced.len(), 1, "one sync of the key directory");
	assert_eq!(synced[0], ["ed25519.pem"], "after the link and the removal");
}

#[test]
fn a_directory_that_cannot_be_synced_means_the_key_is_not_reported_installed() {
	let dir = tempfile::tempdir().expect("dir");
	let path = dir.path().join("ed25519.pem");
	let outcome = install_new_with(&path, "pem", |_| Err(std::io::Error::other("no")));
	assert!(outcome.is_err(), "{outcome:?}");
}

#[test]
fn archives_never_replace_existing_destinations_even_when_they_are_empty() {
	let dir = tempfile::tempdir().expect("dir");
	let removed = dir.path().join("keys/dkim/removed");
	std::fs::create_dir_all(&removed).unwrap();
	let timestamp = crate::clock::rfc3339(NOW).replace(['-', ':'], "");
	let occupied = removed.join(format!("example.org-{timestamp}"));
	std::fs::create_dir(&occupied).unwrap();
	let (first, _) = ensure(dir.path(), "example.org", true, NOW, &[]).unwrap();
	let first_public = public(&first.key_file);
	archive(dir.path(), "example.org", &[], NOW).unwrap();
	assert_eq!(std::fs::read_dir(&occupied).unwrap().count(), 0);
	let first_archive = removed.join(format!("example.org-{timestamp}-1"));
	assert_eq!(public(&first_archive.join("ed25519.pem")), first_public);
	let history = std::fs::read_to_string(first_archive.join("selectors")).unwrap();
	assert!(history.lines().any(|selector| selector == first.selector));
	assert!(
		history
			.lines()
			.any(|selector| selector == first.rsa.as_ref().unwrap().0)
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
		assert_eq!(mode(&first_archive), 0o700);
		assert_eq!(mode(&first_archive.join("ed25519.pem")), 0o600);
		assert_eq!(mode(&first_archive.join("selectors")), 0o600);
		assert_eq!(mode(&removed), 0o700);
	}

	let (second, _) = ensure(dir.path(), "example.org", true, NOW, &[]).unwrap();
	assert_ne!(second.selector, first.selector);
	assert_ne!(
		second.rsa.as_ref().unwrap().0,
		first.rsa.as_ref().unwrap().0
	);
	let second_public = public(&second.key_file);
	assert_ne!(second_public, first_public);
	archive(dir.path(), "example.org", &[], NOW).unwrap();
	assert_eq!(public(&first_archive.join("ed25519.pem")), first_public);
	assert_eq!(
		public(&removed.join(format!("example.org-{timestamp}-2/ed25519.pem"))),
		second_public
	);
}

#[cfg(unix)]
#[test]
fn archiving_a_symlink_does_not_write_outside_the_data_directory() {
	let data = tempfile::tempdir().unwrap();
	let outside = tempfile::tempdir().unwrap();
	let source = key_dir(data.path(), "example.org").unwrap();
	std::fs::create_dir_all(source.parent().unwrap()).unwrap();
	std::os::unix::fs::symlink(outside.path(), &source).unwrap();
	assert!(archive(data.path(), "example.org", &["old".into()], NOW).is_err());
	assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn archives_of_a_domain_with_a_longer_name_do_not_reserve_this_domains_selectors() {
	let dir = tempfile::tempdir().unwrap();
	let (keys, _) = ensure(dir.path(), "a.example-x", false, NOW, &[]).unwrap();
	archive(dir.path(), "a.example-x", &[], NOW).unwrap();
	assert!(
		with_archived_selectors(dir.path(), "a.example", &[])
			.unwrap()
			.is_empty()
	);
	assert_eq!(
		with_archived_selectors(dir.path(), "a.example-x", &[]).unwrap(),
		vec![keys.selector]
	);
}

#[test]
fn a_leftover_without_selectors_reports_the_manual_recovery_path() {
	let dir = tempfile::tempdir().unwrap();
	let source = key_dir(dir.path(), "example.org").unwrap();
	std::fs::create_dir_all(&source).unwrap();
	let error = archive(dir.path(), "example.org", &[], NOW).unwrap_err();
	assert!(source.join("retired").is_file());
	assert!(error.contains(&source.display().to_string()));
	assert!(error.contains("move it by hand to keys/dkim/removed/"));
}

#[test]
fn archiving_merges_history_and_all_rotation_selectors() {
	use crate::dkim::rotate::{Pending, Previous, RotationState, RsaKey};
	let dir = tempfile::tempdir().unwrap();
	let (keys, _) = ensure(dir.path(), "example.org", false, NOW, &[]).unwrap();
	let source = keys.key_file.parent().unwrap();
	let rsa = |selector: &str| {
		Some(RsaKey {
			selector: selector.into(),
			key_file: "rsa.pem".into(),
		})
	};
	let state = RotationState {
		selector: "current".into(),
		rsa: rsa("current-rsa"),
		previous: Some(Previous {
			selector: "previous".into(),
			key_file: "previous.pem".into(),
			retire_at: NOW,
			rsa: rsa("previous-rsa"),
		}),
		pending: Some(Pending {
			selector: "pending".into(),
			key_file: "pending.pem".into(),
			domains: vec!["example.org".into()],
			started_at: NOW,
			withdrawing: None,
			rsa: rsa("pending-rsa"),
		}),
		..RotationState::default()
	};
	std::fs::write(
		source.join("rotation.json"),
		serde_json::to_vec(&state).unwrap(),
	)
	.unwrap();
	std::fs::write(
		source.join("selectors"),
		format!("{}\nhistory\nhistory\nown20000x2", keys.selector),
	)
	.unwrap();
	archive(dir.path(), "example.org", &["state-selector".into()], NOW).unwrap();
	let reserved = with_archived_selectors(dir.path(), "example.org", &[]).unwrap();
	for selector in [
		&keys.selector,
		"history",
		"state-selector",
		"current",
		"current-rsa",
		"previous",
		"previous-rsa",
		"pending",
		"pending-rsa",
	] {
		assert!(reserved.iter().any(|found| found == selector), "{selector}");
	}
	assert_eq!(reserved.len(), 10);
	let entry = crate::config::DkimDomain {
		name: "example.org".into(),
		selector: "configured".into(),
		key_file: keys.key_file,
		rsa_selector: None,
		rsa_key_file: None,
	};
	let selected = crate::dkim::domain_rotate::next_selectors(
		dir.path(),
		&entry,
		None,
		&["own20000".into()],
		false,
		NOW,
	)
	.unwrap();
	assert_eq!(selected.0, "own20000x3");
}

#[test]
fn retired_keys_without_selectors_name_the_archive_and_the_recovery() {
	let dir = tempfile::tempdir().unwrap();
	let archive = dir
		.path()
		.join("keys/dkim/removed/example.org-20260101T000000Z");
	std::fs::create_dir_all(&archive).unwrap();
	std::fs::write(archive.join("ed25519.pem"), "retired key").unwrap();
	let error = with_archived_selectors(dir.path(), "example.org", &[]).unwrap_err();
	assert!(error.contains(&archive.display().to_string()), "{error}");
	assert!(error.contains("selectors"), "{error}");
}
