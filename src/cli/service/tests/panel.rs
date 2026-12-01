use super::command::fixture;
use super::*;

const WARNING_TEXT: &str = "webmail without service";

/// Writes the compose file `execute_with` reads for `file`'s data directory.
/// `panel` adds the web panel to the services it runs.
fn compose(file: &Path, panel: bool) {
	let config = Config::load(file).unwrap();
	let compose = super::super::super::init::compose_file_path(&config.data_dir);
	std::fs::create_dir_all(compose.parent().unwrap()).unwrap();
	let panel = if panel { r#","panel":{}"# } else { "" };
	std::fs::write(
		&compose,
		format!(r#"{{"services":{{"mail":{{"ports":["25:25"],"image":"keep"}}{panel}}}}}"#),
	)
	.unwrap();
}

/// Runs a service change with no restart and returns what it wrote to `err`.
fn change(file: &Path, name: ServiceName, enabled: bool, dry_run: bool) -> String {
	let action = if enabled {
		ServiceCli::Enable { name }
	} else {
		ServiceCli::Disable { name }
	};
	let mut err = Vec::new();
	let code = execute_with(
		file,
		action,
		dry_run,
		false,
		&mut Vec::new(),
		&mut err,
		|_, _| ExitCode::SUCCESS,
	)
	.unwrap();
	assert_eq!(code, ExitCode::SUCCESS);
	String::from_utf8(err).unwrap()
}

#[test]
fn disabling_jmap_with_the_panel_warns_and_still_disables_it() {
	let (_dir, file) = fixture();
	compose(file.path(), true);
	change(file.path(), ServiceName::Jmap, true, false);
	let err = change(file.path(), ServiceName::Jmap, false, false);
	assert!(err.contains(WARNING_TEXT), "missing warning: {err}");
	assert!(
		err.contains("epistle stack restart mail"),
		"the warning must name the restart command: {err}"
	);
	let config = Config::load(file.path()).unwrap();
	assert!(
		config
			.listeners
			.iter()
			.all(|listener| listener.kind != ListenerKind::Jmap),
		"the jmap listener must be gone"
	);
}

#[test]
fn enabling_jmap_with_the_panel_warns() {
	let (_dir, file) = fixture();
	compose(file.path(), true);
	let err = change(file.path(), ServiceName::Jmap, true, false);
	assert!(err.contains(WARNING_TEXT), "missing warning: {err}");
}

#[test]
fn disabling_jmap_without_the_panel_does_not_warn() {
	let (_dir, file) = fixture();
	compose(file.path(), false);
	change(file.path(), ServiceName::Jmap, true, false);
	let err = change(file.path(), ServiceName::Jmap, false, false);
	assert!(!err.contains(WARNING_TEXT), "unexpected warning: {err}");
}

#[test]
fn another_service_does_not_warn_with_the_panel() {
	let (_dir, file) = fixture();
	compose(file.path(), true);
	let mut text = std::fs::read_to_string(file.path()).unwrap();
	text.push_str("[tls]\ncert_file = '/cert.pem'\nkey_file = '/key.pem'\n");
	std::fs::write(file.path(), text).unwrap();
	change(file.path(), ServiceName::Imap, true, false);
	let err = change(file.path(), ServiceName::Imap, false, false);
	assert!(!err.contains(WARNING_TEXT), "unexpected warning: {err}");
}

#[test]
fn a_dry_run_warns_and_changes_nothing() {
	let (_dir, file) = fixture();
	compose(file.path(), true);
	change(file.path(), ServiceName::Jmap, true, false);
	let before = std::fs::read(file.path()).unwrap();
	let err = change(file.path(), ServiceName::Jmap, false, true);
	assert!(err.contains(WARNING_TEXT), "missing warning: {err}");
	assert_eq!(
		std::fs::read(file.path()).unwrap(),
		before,
		"a dry run must keep the configuration bytes"
	);
}

#[test]
fn an_unchanged_jmap_does_not_warn() {
	let (_dir, file) = fixture();
	compose(file.path(), true);
	change(file.path(), ServiceName::Jmap, true, false);
	let first = change(file.path(), ServiceName::Jmap, false, false);
	assert!(first.contains(WARNING_TEXT), "missing warning: {first}");
	let second = change(file.path(), ServiceName::Jmap, false, false);
	assert!(
		second.contains("already disabled"),
		"second disable must be a no-op: {second}"
	);
	assert!(
		!second.contains(WARNING_TEXT),
		"unexpected warning: {second}"
	);
}
