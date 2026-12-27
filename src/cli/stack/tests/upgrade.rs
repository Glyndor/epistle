//! Every command that starts, restarts or recreates the mail service is
//! refused while a database move is cut short. The commands that only read
//! the stack or stop it stay as they were.

use super::*;
use crate::cli::db_upgrade::marker::{self, Marker, VERSION};

fn record() -> Marker {
	Marker {
		version: VERSION,
		from: 18,
		to: 19,
		dump: None,
		compose: String::new(),
	}
}

#[test]
fn up_and_update_are_refused_only_while_the_record_is_there() {
	let dir = tempfile::tempdir().unwrap();
	assert!(!refused_while_upgrading(&StackAction::Up, dir.path()));
	marker::write(dir.path(), &record()).unwrap();
	assert!(refused_while_upgrading(&StackAction::Up, dir.path()));
	assert!(refused_while_upgrading(&StackAction::Update, dir.path()));
	assert!(!refused_while_upgrading(
		&StackAction::Ps { as_json: false },
		dir.path()
	));
	assert!(!refused_while_upgrading(&StackAction::Down, dir.path()));
}

#[test]
fn every_action_that_starts_the_stack_is_refused_while_the_record_is_there() {
	let dir = tempfile::tempdir().unwrap();
	marker::write(dir.path(), &record()).unwrap();
	let starting = [
		StackAction::Up,
		StackAction::Update,
		StackAction::Apply,
		StackAction::Restart { service: None },
		StackAction::Recreate {
			service: "mail".to_string(),
		},
		StackAction::RecreateServices {
			services: vec!["mail".to_string()],
		},
		StackAction::Certs {
			on: true,
			yes: true,
		},
		StackAction::Certs {
			on: false,
			yes: true,
		},
		StackAction::Rollback,
		StackAction::Passthrough {
			verb: "start",
			service: Some("mail".to_string()),
		},
	];
	for action in &starting {
		assert!(refused_while_upgrading(action, dir.path()));
	}
	let reading = [
		StackAction::Down,
		StackAction::Ps { as_json: false },
		StackAction::Passthrough {
			verb: "stop",
			service: Some("mail".to_string()),
		},
	];
	for action in &reading {
		assert!(!refused_while_upgrading(action, dir.path()));
	}
}

#[test]
fn stack_up_and_update_exit_refused_while_the_record_is_there() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("mail.toml");
	let text = format!(
		"hostname = 'mail.example.org'\ndomains = ['example.org']\ndata_dir = {:?}\n",
		dir.path()
	);
	crate::storage::write_secret(&path, text.as_bytes()).unwrap();
	marker::write(dir.path(), &record()).unwrap();
	for cli in [StackCli::Up, StackCli::Update] {
		assert_eq!(
			run_from_path(&path, cli, false),
			ExitCode::from(crate::cli::exit::POLICY)
		);
	}
}

#[test]
fn the_database_rollback_logs_and_resources_stay_allowed_while_the_record_is_there() {
	let dir = tempfile::tempdir().unwrap();
	marker::write(dir.path(), &record()).unwrap();
	let reading = [
		StackAction::RollbackDb,
		StackAction::Logs(logs::LogsArgs::default()),
		StackAction::Resources {
			action: None,
			json: false,
		},
	];
	for action in &reading {
		assert!(!refused_while_upgrading(action, dir.path()));
	}
}
