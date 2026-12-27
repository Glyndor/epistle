//! `Config::load_in_two_steps`, the load `serve` uses, answers as `Config::load`
//! does: the same error text for the same fault, and the same warnings.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use super::*;

/// A configuration file in `dir`, with `extra` after the base keys.
fn write_config(dir: &Path, extra: &str) -> PathBuf {
	use std::os::unix::fs::PermissionsExt;
	let path = dir.join("epistle.toml");
	let body = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n{extra}",
		dir.canonicalize().expect("canonical data dir")
	);
	std::fs::write(&path, body).expect("write config");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
	path
}

/// What a load said: the warnings of a configuration, or the error text.
type Answer = Result<Vec<String>, String>;

fn by_load(path: &Path) -> Answer {
	Config::load(path)
		.map(|config| config.adjusted)
		.map_err(|error| error.to_string())
}

fn by_two_steps(path: &Path) -> Answer {
	Config::load_in_two_steps(path, |_, _| Ok(()))
		.map(|config| config.adjusted)
		.map_err(|error| error.to_string())
}

#[test]
fn a_configuration_with_an_unknown_key_gets_the_same_error_both_ways() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = write_config(dir.path(), "bogus_key = 1\n");
	let load = by_load(&path);
	assert!(load.is_err(), "{load:?}");
	assert_eq!(by_two_steps(&path), load);
}

#[test]
fn a_bad_value_in_a_file_of_the_data_dir_gets_the_same_error_both_ways() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("domains.toml"), "this is = not toml [\n").expect("state");
	let path = write_config(dir.path(), "");
	let load = by_load(&path);
	assert!(load.is_err(), "{load:?}");
	assert_eq!(by_two_steps(&path), load);
}

#[test]
fn a_configuration_that_only_warns_gets_the_same_warnings_both_ways() {
	let dir = tempfile::tempdir().expect("tempdir");
	// Below the least message size the server holds: it is raised, and said so.
	let path = write_config(dir.path(), "max_message_size = 1\n");
	let load = by_load(&path);
	assert!(
		load.as_ref().is_ok_and(|warnings| !warnings.is_empty()),
		"{load:?}"
	);
	assert_eq!(by_two_steps(&path), load);
}

#[test]
fn the_privileges_are_handed_over_before_the_parse_and_the_answer_is_the_same() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = write_config(dir.path(), "[privileges]\nuser = \"nobody\"\n");
	let handed = Cell::new(None);
	let steps = Config::load_in_two_steps(&path, |data_dir, privileges| {
		handed.set(Some((data_dir.to_path_buf(), privileges.user.clone())));
		Ok(())
	})
	.map(|config| config.adjusted)
	.map_err(|error| error.to_string());
	let (data_dir, user) = handed
		.take()
		.expect("the hook was given the data dir and the user");
	assert_eq!(data_dir, dir.path().canonicalize().expect("canonical"));
	assert_eq!(user, "nobody");
	assert_eq!(steps, by_load(&path));
}

#[test]
fn a_data_dir_or_privileges_the_validation_refuses_are_refused_before_the_hook() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("epistle.toml");
	let privileges = "[privileges]\nuser = \"nobody\"\n";
	for (data_dir, extra) in [
		("data", privileges),
		("", privileges),
		("/var/lib/epistle", "[privileges]\nuser = \" \"\n"),
		(
			"/var/lib/epistle",
			"[privileges]\nuser = \"nobody\"\ngroup = \"\"\n",
		),
	] {
		let body = format!("hostname = \"mail.example.org\"\ndata_dir = {data_dir:?}\n{extra}");
		std::fs::write(&path, body).expect("write config");
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
		let called = Cell::new(false);
		let steps = Config::load_in_two_steps(&path, |_, _| {
			called.set(true);
			Ok(())
		})
		.map(|config| config.adjusted)
		.map_err(|error| error.to_string());
		assert!(
			!called.get(),
			"{data_dir:?} {extra:?}: something was opened"
		);
		assert!(steps.is_err(), "{steps:?}");
		assert_eq!(steps, by_load(&path));
	}
}

/// Runs the two-step load with `hook`, reporting whether the hook ran.
fn by_two_steps_with(
	path: &Path,
	hook: impl FnOnce(&Path, &super::Privileges) -> Result<(), ConfigError>,
) -> (bool, Answer) {
	let called = Cell::new(false);
	let answer = Config::load_in_two_steps(path, |data_dir, privileges| {
		called.set(true);
		hook(data_dir, privileges)
	})
	.map(|config| config.adjusted)
	.map_err(|error| error.to_string());
	(called.get(), answer)
}

#[test]
fn a_hook_error_is_the_answer_and_an_unknown_key_in_the_same_file_is_not_reported() {
	let dir = tempfile::tempdir().expect("tempdir");
	// The unknown key is read only after the hook, so the hook's error wins.
	let path = write_config(
		dir.path(),
		"bogus_key = 1\n[privileges]\nuser = \"nobody\"\n",
	);
	let (called, answer) = by_two_steps_with(&path, |_, _| {
		Err(ConfigError::Invalid("the hook refused".into()))
	});
	assert!(
		called,
		"the hook must run for a file that names [privileges]"
	);
	let error = answer.expect_err("the hook's error must be the answer");
	assert!(error.contains("the hook refused"), "{error}");
	assert!(!error.contains("bogus_key"), "{error}");
}

#[test]
fn without_privileges_the_hook_is_not_called_and_the_answer_is_the_load() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = write_config(dir.path(), "");
	let (called, answer) = by_two_steps_with(&path, |_, _| Ok(()));
	assert!(!called, "the hook must not run without [privileges]");
	assert_eq!(answer, by_load(&path));
}

#[test]
fn privileges_without_a_user_are_refused_as_the_load_refuses_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = write_config(dir.path(), "[privileges]\ngroup = \"mail\"\n");
	let (called, answer) = by_two_steps_with(&path, |_, _| Ok(()));
	assert!(
		!called,
		"the hook must not run for privileges without a user"
	);
	assert!(answer.is_err(), "{answer:?}");
	assert_eq!(answer, by_load(&path));
}

#[test]
fn a_file_open_to_others_that_names_privileges_is_refused_before_the_hook() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let path = write_config(dir.path(), "[privileges]\nuser = \"nobody\"\n");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
	let (called, answer) = by_two_steps_with(&path, |_, _| Ok(()));
	assert!(!called, "the hook must not run for a file open to others");
	assert!(answer.is_err(), "{answer:?}");
	assert_eq!(answer, by_load(&path));
}

#[test]
fn a_data_dir_with_an_unset_variable_is_refused_as_the_load_refuses_it() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("epistle.toml");
	let body = "hostname = \"mail.example.org\"\n\
		data_dir = \"${EPISTLE_TWO_STEPS_UNSET_VAR}/mail\"\n\
		[privileges]\nuser = \"nobody\"\n";
	std::fs::write(&path, body).expect("write config");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
	let (called, answer) = by_two_steps_with(&path, |_, _| Ok(()));
	assert!(!called, "the hook must not run for an unset variable");
	assert!(answer.is_err(), "{answer:?}");
	assert_eq!(answer, by_load(&path));
}
