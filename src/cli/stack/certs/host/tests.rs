//! The compose file that `certs enable` and `disable` write is written only
//! with its dumps folder present, because `mail` mounts that folder read-only.

use super::*;

fn config_for(data_dir: &Path) -> Config {
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		data_dir
	))
	.expect("config")
}

#[test]
fn the_compose_file_is_written_once_its_dumps_folder_exists() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let compose = data_dir.join("compose").join("compose.yaml");
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose folder");
	let config = config_for(&data_dir);
	let mut host = StackHost {
		config: &config,
		compose: compose.as_path(),
		podup: "podup",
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
fn the_compose_file_is_not_written_when_its_dumps_folder_cannot_be_made() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let compose = data_dir.join("compose").join("compose.yaml");
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("compose folder");
	// A file where the dumps folder belongs: the folder cannot be made.
	std::fs::write(crate::cli::stack::dumps::dir(&data_dir), b"not a folder").expect("blocker");
	let config = config_for(&data_dir);
	let mut host = StackHost {
		config: &config,
		compose: compose.as_path(),
		podup: "podup",
	};
	assert!(host.write_compose("{}\n").is_err());
	assert!(
		!compose.exists(),
		"no compose file is written while its dumps folder is missing"
	);
}
