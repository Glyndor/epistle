//! A certificate kept outside the configuration directory and `data_dir` is
//! mounted read-only in `mail`, with the directory its symlinks lead to.

#![cfg(unix)]

use std::os::unix::fs::symlink;
use std::path::PathBuf;

use serde_json::Value;

use crate::cli::init::compose::{ComposeFile, minimal_answers};

/// The `mail` binds of a stack whose configuration names a certbot-like pair,
/// with the root the directories are under.
fn binds(extra: &str) -> (tempfile::TempDir, PathBuf, Vec<Value>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = std::fs::canonicalize(dir.path()).expect("canonical");
	let (live, archive) = (root.join("le/live/mail"), root.join("le/archive/mail"));
	for path in [&live, &archive, &root.join("etc"), &root.join("data")] {
		std::fs::create_dir_all(path).expect("directory");
	}
	for name in ["fullchain", "privkey"] {
		std::fs::write(archive.join(format!("{name}1.pem")), "x").expect("file");
		symlink(
			format!("../../archive/mail/{name}1.pem"),
			live.join(format!("{name}.pem")),
		)
		.expect("symlink");
	}
	let mut answers = minimal_answers();
	answers.data_dir = root.join("data");
	answers.config_path = root.join("etc/mail.toml");
	std::fs::write(
		&answers.config_path,
		format!(
			"[tls]\ncert_file = {:?}\nkey_file = {:?}\n{extra}",
			live.join("fullchain.pem").display().to_string(),
			live.join("privkey.pem").display().to_string(),
		),
	)
	.expect("config");
	let file = ComposeFile::build(&answers, Vec::new(), false, &[], &[]);
	let value = serde_json::to_value(&file).expect("compose");
	let binds = value["services"]["mail"]["volumes"]
		.as_array()
		.expect("volumes")
		.iter()
		.filter(|volume| {
			volume["target"]
				.as_str()
				.is_some_and(|target| target.starts_with(&root.join("le").display().to_string()))
		})
		.cloned()
		.collect();
	(dir, root, binds)
}

#[test]
fn an_external_pair_mounts_its_directories_read_only_and_unlabelled() {
	let (_dir, root, binds) = binds("");
	let targets: Vec<&str> = binds
		.iter()
		.filter_map(|bind| bind["target"].as_str())
		.collect();
	assert_eq!(
		targets,
		[
			root.join("le/live/mail").display().to_string(),
			root.join("le/archive/mail").display().to_string(),
		]
	);
	for bind in &binds {
		assert_eq!(bind["read_only"], true, "{bind}");
		assert_eq!(bind["source"], bind["target"], "{bind}");
		assert!(bind.get("bind").is_none(), "no relabel: {bind}");
	}
}

#[test]
fn an_issued_certificate_leaves_the_bootstrap_pair_unmounted() {
	let (_dir, _root, binds) = binds("[acme]\n");
	assert!(binds.is_empty(), "{binds:?}");
}

/// The binds under a directory that holds a pair and `others`.
fn binds_beside(others: &[&str]) -> Vec<Value> {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = std::fs::canonicalize(dir.path()).expect("canonical");
	let home = root.join("home/alice");
	for path in [&home, &root.join("etc"), &root.join("data")] {
		std::fs::create_dir_all(path).expect("directory");
	}
	for name in ["mail.pem", "mail.key"].iter().chain(others) {
		std::fs::write(home.join(name), "x").expect("file");
	}
	let mut answers = minimal_answers();
	answers.data_dir = root.join("data");
	answers.config_path = root.join("etc/mail.toml");
	std::fs::write(
		&answers.config_path,
		format!(
			"[tls]\ncert_file = {:?}\nkey_file = {:?}\n",
			home.join("mail.pem").display().to_string(),
			home.join("mail.key").display().to_string(),
		),
	)
	.expect("config");
	let file = ComposeFile::build(&answers, Vec::new(), false, &[], &[]);
	let value = serde_json::to_value(&file).expect("compose");
	value["services"]["mail"]["volumes"]
		.as_array()
		.expect("volumes")
		.iter()
		.filter(|volume| volume["target"] == home.display().to_string().as_str())
		.cloned()
		.collect()
}

#[test]
fn a_directory_that_holds_other_files_is_not_mounted() {
	for other in [".env", "notes.txt"] {
		let binds = binds_beside(&[other]);
		assert!(binds.is_empty(), "{other}: {binds:?}");
	}
}

#[test]
fn a_directory_of_certificate_material_is_mounted() {
	let binds = binds_beside(&["ca.cer", "README", "mail.conf"]);
	assert_eq!(binds.len(), 1, "{binds:?}");
}
