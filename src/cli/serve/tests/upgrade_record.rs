//! `serve` does not start while a database move is cut short, and starts once
//! its record is gone.

use super::*;
use crate::cli::db_upgrade::marker::{self, Marker, VERSION};
use std::path::Path;

fn config(data_dir: &Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	toml::from_str(&toml).expect("base config")
}

#[test]
fn serve_does_not_start_while_a_cut_database_move_is_recorded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = Marker {
		version: VERSION,
		from: 18,
		to: 19,
		dump: None,
		compose: String::new(),
	};
	marker::write(dir.path(), &record).expect("write the record");
	assert_eq!(
		run(config(dir.path()), ServeRole::All),
		std::process::ExitCode::FAILURE
	);
	marker::remove(dir.path()).expect("remove the record");
	assert_eq!(
		run(config(dir.path()), ServeRole::All),
		std::process::ExitCode::SUCCESS
	);
}

#[test]
fn the_mail_role_is_refused_while_a_cut_database_move_is_recorded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = Marker {
		version: VERSION,
		from: 18,
		to: 19,
		dump: None,
		compose: String::new(),
	};
	marker::write(dir.path(), &record).expect("write the record");
	assert_eq!(
		run_from(config(dir.path()), ServeRole::Mail, None),
		std::process::ExitCode::FAILURE
	);
}

#[test]
fn the_certificates_role_is_not_refused_for_the_cut_database_move() {
	let dir = tempfile::tempdir().expect("tempdir");
	let record = Marker {
		version: VERSION,
		from: 18,
		to: 19,
		dump: None,
		compose: String::new(),
	};
	marker::write(dir.path(), &record).expect("write the record");
	// The certificates role does not read the record: its start fails on the
	// missing `[acme]` section, which is not the refusal the mail roles give.
	let runtime = tokio::runtime::Runtime::new().expect("runtime");
	let error = runtime
		.block_on(super::certs::serve(config(dir.path())))
		.expect_err("the certificates role needs [acme]");
	assert!(
		!error.to_string().contains("cut short"),
		"the certificates role refused for the cut move: {error}"
	);
	assert_eq!(
		run_from(config(dir.path()), ServeRole::Certs, None),
		std::process::ExitCode::FAILURE
	);
}
