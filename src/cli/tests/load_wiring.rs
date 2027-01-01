//! Which commands read the configuration strictly. A file the validation
//! refuses is read by `epistle status`, to report on it, and by
//! `epistle secret seal` of one value, to mend it; every command that acts on
//! the data or serves mail refuses it. The wiring is fixed here
//! by the text of the call sites, because the commands that need root, a
//! database or a terminal cannot be driven from a unit test.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
	PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn source(relative: &str) -> String {
	std::fs::read_to_string(root().join(relative)).expect(relative)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
	for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
		let path = entry.path();
		if path.is_dir() {
			rust_files(&path, out);
		} else if path.extension().is_some_and(|ext| ext == "rs") {
			out.push(path);
		}
	}
}

/// The lenient load is called from `status`, from the arm of `secret` that
/// seals one value and from the tests of the loader, and from nowhere else.
#[test]
fn only_status_and_the_seal_of_one_value_read_the_configuration_leniently() {
	let mut files = Vec::new();
	rust_files(&root(), &mut files);
	let mut users: Vec<String> = files
		.iter()
		.filter(|path| {
			std::fs::read_to_string(path).is_ok_and(|text| {
				text.contains("load_lenient(") && !text.contains("fn load_lenient(")
			})
		})
		.map(|path| path.strip_prefix(root()).unwrap().display().to_string())
		.filter(|name| {
			!name.starts_with("config/")
				&& !name.starts_with("cli/status/")
				&& name != "cli/tests/load_wiring.rs"
				&& name != "cli/secret/mod.rs"
		})
		.collect();
	users.sort();
	assert!(
		users.is_empty(),
		"lenient load used outside status and the seal of one value: {users:?}"
	);
	let secret = source("cli/secret/mod.rs");
	assert_eq!(secret.matches("load_lenient(").count(), 1);
	let seals_one = secret
		.split("SecretCli::Seal { all: false } =>")
		.nth(1)
		.and_then(|rest| rest.split("SecretCli::Seal { all: true } =>").next())
		.expect("the arm that seals one value");
	assert!(seals_one.contains("Config::load_lenient("), "{seals_one}");
}

#[test]
fn status_reads_the_configuration_leniently() {
	assert!(source("cli/status/mod.rs").contains("Config::load_lenient(path)"));
}

#[test]
fn the_commands_that_act_on_the_data_read_it_strictly() {
	let dispatch = source("cli/dispatch/mod.rs");
	let backup = dispatch
		.split("Command::Backup { config, action }")
		.nth(1)
		.and_then(|rest| rest.lines().next())
		.expect("the backup arm");
	assert!(backup.contains("backup_ops::backup(&config"), "{backup}");
	assert!(source("cli/dispatch/backup_ops.rs").contains("with_config(config,"));
	let serve = dispatch
		.split("Command::Serve { config, role }")
		.nth(1)
		.and_then(|rest| rest.lines().next())
		.expect("the serve arm");
	assert!(serve.contains("serve::load(&config, role)"), "{serve}");
	let roles = source("cli/serve/run.rs");
	assert!(
		roles.contains("Config::load_in_two_steps("),
		"the listeners read the configuration strictly, in two steps"
	);
	assert!(source("cli/dispatch/restore/mod.rs").contains("Config::load(&config)"));
	assert!(source("cli/stack/rollback/run.rs").contains("Config::load(config_path)"));
}
