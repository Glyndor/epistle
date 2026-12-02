use super::command::fixture;
use super::*;

const WARNING_TEXT: &str = "webmail without service";

/// Writes the compose file `execute_with` reads for `file`'s data directory.
/// `panel` adds the web panel to the services it runs.
fn compose(file: &Path, panel: bool) {
	let config = Config::load(file).unwrap();
	let compose = super::super::super::init::compose_file_path(&config.data_dir);
	std::fs::create_dir_all(compose.parent().unwrap()).unwrap();
	let panel = if panel {
		r#","panel":{"environment":{"EPISTLE_API_URL":"http://127.0.0.1:8025"}}"#
	} else {
		""
	};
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

const API_OFF_TEXT: &str = "takes it out of the stack";
const API_MOVED_TEXT: &str = "calls the api on another port";

/// A fixture with the `[api]` section the loader demands, and the api
/// listener when `listener` is set.
fn api_fixture(listener: bool) -> (tempfile::TempDir, tempfile::NamedTempFile) {
	let (dir, file) = fixture();
	let mut text = std::fs::read_to_string(file.path()).unwrap();
	if listener {
		text.push_str("\n[[listeners]]\nkind = 'api'\naddr = '127.0.0.1'\n");
	}
	text.push_str(
		"\n[api]\ntoken_hash = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n",
	);
	std::fs::write(file.path(), text).unwrap();
	(dir, file)
}

/// Moves the api listener to `port` through the command `set` runs, with no
/// restart, and returns what it wrote to `err`.
fn move_api(file: &Path, port: u16, dry_run: bool) -> String {
	let mut err = Vec::new();
	let code = super::super::set::run(
		file,
		super::super::set::Request {
			name: ServiceName::Api,
			bind: None,
			port: Some(port),
		},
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
fn disabling_the_api_with_the_panel_warns() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), true);
	let err = change(file.path(), ServiceName::Api, false, false);
	assert!(err.contains(API_OFF_TEXT), "missing warning: {err}");
}

#[test]
fn disabling_the_api_without_the_panel_does_not_warn() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), false);
	let err = change(file.path(), ServiceName::Api, false, false);
	assert!(!err.contains(API_OFF_TEXT), "unexpected warning: {err}");
}

#[test]
fn enabling_the_api_does_not_warn() {
	let (_dir, file) = api_fixture(false);
	compose(file.path(), true);
	let err = change(file.path(), ServiceName::Api, true, false);
	assert!(!err.contains(API_OFF_TEXT), "unexpected warning: {err}");
	assert!(!err.contains(API_MOVED_TEXT), "unexpected warning: {err}");
}

#[test]
fn moving_the_api_port_with_the_panel_warns() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), true);
	let err = move_api(file.path(), 8125, false);
	assert!(err.contains(API_MOVED_TEXT), "missing warning: {err}");
	let config = Config::load(file.path()).unwrap();
	let api = config
		.listeners
		.iter()
		.find(|listener| listener.kind == ListenerKind::Api)
		.unwrap();
	assert_eq!(api.socket_addr().port(), 8125, "the move must still happen");
}

#[test]
fn a_dry_run_of_a_port_move_warns_and_changes_nothing() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), true);
	let before = std::fs::read(file.path()).unwrap();
	let err = move_api(file.path(), 8125, true);
	assert!(err.contains(API_MOVED_TEXT), "missing warning: {err}");
	assert_eq!(
		std::fs::read(file.path()).unwrap(),
		before,
		"a dry run must keep the configuration bytes"
	);
}

#[test]
fn moving_the_api_back_to_the_port_the_panel_calls_does_not_warn() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), false);
	move_api(file.path(), 8125, false);
	compose(file.path(), true);
	let err = move_api(file.path(), 8025, false);
	assert!(!err.contains(API_MOVED_TEXT), "unexpected warning: {err}");
	assert!(
		err.contains("api set to"),
		"the move itself must still be reported: {err}"
	);
}

#[test]
fn setting_the_api_to_its_own_port_does_not_warn() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), true);
	let err = move_api(file.path(), 8025, false);
	assert!(!err.contains(API_MOVED_TEXT), "unexpected warning: {err}");
}

#[test]
fn moving_the_api_port_without_the_panel_does_not_warn() {
	let (_dir, file) = api_fixture(true);
	compose(file.path(), false);
	let err = move_api(file.path(), 8125, false);
	assert!(!err.contains(API_MOVED_TEXT), "unexpected warning: {err}");
}
