//! The update writes the compose file only with its dumps folder present,
//! because `mail` mounts that folder read-only. A stack that never took a
//! dump has no such folder.

use super::super::Live;
use super::super::execute::UpdateHost;
use crate::config::Config;
use std::path::Path;

fn config_for(data_dir: &Path) -> Config {
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		data_dir
	))
	.expect("config")
}

#[test]
fn an_update_makes_the_dumps_folder_before_it_writes_the_compose_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let compose = data_dir.join("compose").join("compose.yaml");
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose folder");
	let config = config_for(&data_dir);
	let mut host = Live {
		config: &config,
		compose: compose.as_path(),
		podup: "podup",
		database: false,
		certs: false,
		config_path: data_dir.as_path(),
	};
	host.write_compose("{}\n")
		.expect("the compose file is written");
	assert!(
		crate::cli::stack::dumps::dir(&data_dir).is_dir(),
		"the dumps folder is made before the compose file that mounts it"
	);
	assert_eq!(std::fs::read_to_string(&compose).expect("read"), "{}\n");
}

#[test]
fn an_update_writes_no_compose_file_while_the_dumps_folder_is_missing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let compose = data_dir.join("compose").join("compose.yaml");
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose folder");
	// A file where the dumps folder belongs: the folder cannot be made.
	std::fs::write(crate::cli::stack::dumps::dir(&data_dir), b"not a folder").expect("blocker");
	let config = config_for(&data_dir);
	let mut host = Live {
		config: &config,
		compose: compose.as_path(),
		podup: "podup",
		database: false,
		certs: false,
		config_path: data_dir.as_path(),
	};
	assert!(host.write_compose("{}\n").is_err());
	assert!(
		!compose.exists(),
		"no compose file is written while its dumps folder is missing"
	);
}
