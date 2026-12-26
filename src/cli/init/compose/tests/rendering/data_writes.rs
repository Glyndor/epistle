//! The generated compose folder and the dumps taken before an update are read
//! only inside every container that mounts the data directory. `mail` reads
//! them and writes neither: the compose file says what the host runs, and the
//! dumps are what `stack rollback` restores.

use super::*;
use std::path::Path;

/// Whether `service` can write `path`. Every mount of the service counts: a
/// bind mount, a named volume or a tmpfs. The last mount that targets `path`
/// decides; without one, the last mount above it does. A path no mount covers
/// is not writable through the service.
fn writable(service: &serde_json::Value, path: &Path) -> bool {
	let mut mounts: Vec<(&Path, bool)> = Vec::new();
	for mount in service["volumes"].as_array().into_iter().flatten() {
		// The short form is `source:target[:options]`; the long form is a map.
		let (target, read_only) = match mount.as_str() {
			Some(short) => {
				let mut parts = short.split(':').skip(1);
				let Some(target) = parts.next() else {
					continue;
				};
				(target, parts.any(|option| option == "ro"))
			}
			None => {
				let Some(target) = mount["target"].as_str() else {
					continue;
				};
				(target, mount["read_only"] == true)
			}
		};
		mounts.push((Path::new(target), read_only));
	}
	for tmpfs in service["tmpfs"].as_array().into_iter().flatten() {
		let Some(tmpfs) = tmpfs.as_str() else {
			continue;
		};
		let mut parts = tmpfs.split(':');
		let target = parts.next().unwrap_or_default();
		mounts.push((Path::new(target), parts.any(|option| option == "ro")));
	}
	let exact = mounts.iter().rev().find(|(target, _)| *target == path);
	let covering = mounts
		.iter()
		.rev()
		.find(|(target, _)| path.starts_with(target));
	match exact.or(covering) {
		Some(&(_, read_only)) => !read_only,
		None => false,
	}
}

#[test]
fn a_named_volume_or_a_tmpfs_over_a_path_makes_it_writable() {
	let compose = Path::new("/var/lib/epistle/compose");
	let named = serde_json::json!({"volumes": ["cache:/var/lib/epistle/compose"]});
	assert!(writable(&named, compose), "a named volume is writable");
	let tmpfs = serde_json::json!({"tmpfs": ["/var/lib/epistle/backups"]});
	assert!(writable(&tmpfs, Path::new("/var/lib/epistle/backups")));
	let read_only = serde_json::json!({"volumes": ["cache:/var/lib/epistle/compose:ro"]});
	assert!(!writable(&read_only, compose), "a read-only volume is not");
}

#[test]
fn no_service_can_write_the_compose_folder_or_the_dumps() {
	for database in [false, true] {
		for certs in [false, true] {
			// The data directory of a stack, outside `/tmp`: a service that
			// mounts a tmpfs there does not mount the host's data directory.
			let mut answers = stack_answers();
			answers.services.certs = certs;
			answers.services.database = database;
			let value = render(&answers, database);
			let compose = crate::cli::init::compose_file_path(&answers.data_dir)
				.parent()
				.unwrap()
				.to_path_buf();
			let dumps = crate::cli::stack::dumps::dir(&answers.data_dir);
			for (name, service) in value["services"].as_object().unwrap() {
				for path in [&compose, &dumps] {
					assert!(
						!writable(service, path),
						"{name} can write {} (database {database}, certs {certs})",
						path.display()
					);
				}
			}
			assert!(
				writable(&value["services"]["mail"], &answers.data_dir),
				"mail keeps its data directory writable (database {database}, certs {certs})"
			);
		}
	}
}

#[test]
fn a_compose_file_is_not_written_when_the_dumps_folder_cannot_exist() {
	let dir = tempfile::tempdir().unwrap();
	let mut answers = stack_answers();
	answers.data_dir = dir.path().join("data");
	answers.config_path = dir.path().join("etc").join("mail.toml");
	std::fs::create_dir_all(&answers.data_dir).unwrap();
	// A file where the dumps folder belongs: the folder cannot be made, and
	// `mail` cannot start with a mount whose source is missing.
	std::fs::write(
		crate::cli::stack::dumps::dir(&answers.data_dir),
		b"not a folder",
	)
	.unwrap();
	let mut report = crate::cli::init::apply::Report::default();
	assert!(
		ensure_compose_file(&answers, false, &mut report).is_err(),
		"the compose file is refused while its dumps folder is missing"
	);
	assert!(!crate::cli::init::compose_file_path(&answers.data_dir).exists());
}
