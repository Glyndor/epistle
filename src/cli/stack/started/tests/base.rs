//! Tests for reading the mail container start time. `sh -f <compose>` plays
//! the part of `podup -f <compose> ps ...`: it runs the compose file as a
//! script, so the stub needs no executable file written during the test
//! (writing then executing a file races with other test threads forking).

use std::time::{Duration, Instant};

use super::{
	mail_started_at, parse_service_started, parse_started, parse_version, service_started_at,
	service_version, started_at_with,
};

fn stack(dir: &std::path::Path, script: &str) -> std::path::PathBuf {
	let compose = dir.join("compose");
	std::fs::create_dir_all(&compose).expect("compose dir");
	let file = compose.join("compose.yaml");
	std::fs::write(&file, script).expect("compose file");
	file
}

#[test]
fn the_mail_row_start_time_is_read_from_rfc3339_or_epoch() {
	let rfc = r#"[{"Service":"db","StartedAt":"2020-01-01T00:00:00Z"},
		{"Service":"mail","StartedAt":"2026-10-09T08:00:00Z"}]"#;
	assert_eq!(parse_started(rfc), Ok(1_791_532_800));
	let epoch = r#"[{"Service":"mail","StartedAt":1791532800}]"#;
	assert_eq!(parse_started(epoch), Ok(1_791_532_800));
}

#[test]
fn a_missing_field_or_service_is_a_reason_not_a_guess() {
	assert_eq!(
		parse_started(r#"[{"Service":"mail"}]"#),
		Err("podup does not report when the container started".to_string())
	);
	assert_eq!(
		parse_started(r#"[{"Service":"db","StartedAt":"2026-10-09T08:00:00Z"}]"#),
		Err("the mail service is not running".to_string())
	);
	assert!(parse_started("not json").is_err());
}

#[test]
fn without_a_compose_file_the_start_time_is_not_observable() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert_eq!(mail_started_at(dir.path(), "sh"), Ok(None));
}

#[test]
fn the_start_time_comes_from_the_podup_output() {
	let dir = tempfile::tempdir().expect("tempdir");
	let file = stack(
		dir.path(),
		r#"printf '%s' '[{"Service":"mail","StartedAt":"2026-10-09T08:00:00Z"}]'"#,
	);
	assert_eq!(
		started_at_with("sh", &file, Duration::from_secs(5)),
		Ok(1_791_532_800)
	);
}

#[test]
fn a_failing_podup_is_reported() {
	let dir = tempfile::tempdir().expect("tempdir");
	let file = stack(dir.path(), "exit 3");
	let error = started_at_with("sh", &file, Duration::from_secs(5)).unwrap_err();
	assert!(error.contains("podup ps exited"), "{error}");
}

#[test]
fn a_hung_podup_is_abandoned_at_the_deadline() {
	let dir = tempfile::tempdir().expect("tempdir");
	let file = stack(dir.path(), "exec sleep 30");
	let began = Instant::now();
	let error = started_at_with("sh", &file, Duration::from_millis(200)).unwrap_err();
	assert_eq!(error, "podup ps timed out after 0s");
	assert!(began.elapsed() < Duration::from_secs(5), "waited too long");
}

#[test]
fn another_service_start_time_is_read_and_a_missing_row_is_none() {
	let rows = r#"[{"Service":"mail","StartedAt":1},{"Service":"certs","StartedAt":2}]"#;
	assert_eq!(parse_service_started(rows, "certs"), Ok(Some(2)));
	assert_eq!(parse_service_started(rows, "db"), Ok(None));
	assert!(parse_service_started(r#"[{"Service":"certs"}]"#, "certs").is_err());
}

#[test]
fn the_version_line_is_read_and_anything_else_is_an_error() {
	assert_eq!(parse_version("epistle 0.16.0\n"), Ok("0.16.0".to_string()));
	assert!(parse_version("").is_err());
	assert!(parse_version("0.16.0\n").is_err());
}

#[test]
fn a_service_is_asked_for_its_start_and_its_version() {
	let dir = tempfile::tempdir().expect("tempdir");
	let compose = stack(
		dir.path(),
		"case \"$*\" in\n\
		 *ps*) echo '[{\"Service\":\"certs\",\"StartedAt\":7}]' ;;\n\
		 'exec -T certs /usr/bin/epistle --version') echo 'epistle 1.2.3' ;;\n\
		 *) exit 1 ;;\n\
		 esac\n",
	);
	assert_eq!(service_started_at("sh", &compose, "certs"), Ok(Some(7)));
	assert_eq!(
		service_version("sh", &compose, "certs", "/usr/bin/epistle"),
		Ok("1.2.3".to_string())
	);
	let error = service_version("sh", &compose, "mail", "/usr/bin/epistle")
		.expect_err("the stub refuses it");
	assert!(error.contains("podup exec mail exited"), "{error}");
}
