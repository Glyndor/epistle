//! The exit code of an import whose configuration change is followed by a
//! restart of the mail service: a restart that fails fails the command, and
//! one that works keeps the import's own code.

use super::*;

/// A configuration file with a data directory whose stack is installed, so
/// the change is followed by a restart.
fn config_with_stack(dir: &Path) -> PathBuf {
	let data = dir.join("data");
	std::fs::create_dir_all(&data).expect("data");
	let file = dir.join("mail.toml");
	std::fs::write(
		&file,
		format!(
			"hostname = \"mail.new.example\"\ndata_dir = \"{}\"\ndomains = []\n",
			data.display()
		),
	)
	.expect("config");
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let compose = crate::cli::init::compose_file_path(&data);
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose dir");
	std::fs::write(&compose, "{}").expect("compose");
	file
}

#[test]
fn a_failed_mail_restart_fails_the_import_and_a_working_one_keeps_its_code() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config_with_stack(dir.path());
	let failed_restart = finish(&config, ExitCode::SUCCESS, true, |_, _| ExitCode::FAILURE);
	assert_ne!(failed_restart, ExitCode::SUCCESS);
	let kept = finish(&config, ExitCode::FAILURE, true, |_, _| ExitCode::SUCCESS);
	assert_eq!(kept, ExitCode::FAILURE);
	let done = finish(&config, ExitCode::SUCCESS, true, |_, _| ExitCode::SUCCESS);
	assert_eq!(done, ExitCode::SUCCESS);
}

#[test]
fn a_state_commit_that_fails_after_the_configuration_changed_still_restarts_the_mail_service() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config_with_stack(dir.path());
	let seeded = crate::config::Config::load(&config).expect("load");
	crate::domain::state::edit::seed(&seeded).expect("domains.toml");
	crate::aliases::edit::seed(&seeded).expect("address-aliases.toml");
	let source = dir.path().join("mox");
	std::fs::create_dir_all(&source).expect("mox dir");
	crate::migrate::mox::fixture::write(&source);
	let mut plan = crate::migrate::mox::read(&source).expect("plan");
	// The state file refuses an alias in a domain nothing hosts, after the
	// domains were written to it.
	plan.aliases.push(crate::migrate::import::Alias {
		address: "team@other.example".into(),
		members: vec!["alice@example.com".into()],
		hidden: false,
	});
	let args = ImportArgs {
		passwords_out: None,
		password_reset: true,
		merge: false,
		dry_run: false,
		json: false,
	};
	let mut out = Vec::new();
	let (code, changed) = import(&config, Ok(plan), &args, &mut out);
	assert_eq!(code, ExitCode::FAILURE);
	assert!(changed, "the configuration file gained the [dkim] default");
	let mut restarted = false;
	let finished = finish(&config, code, changed, |_, _| {
		restarted = true;
		ExitCode::SUCCESS
	});
	assert!(
		restarted,
		"the changed configuration is loaded by a restart"
	);
	assert_eq!(finished, ExitCode::FAILURE);
}
