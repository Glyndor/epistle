//! Tests for which services still mount the host's epistle binary once the
//! operator's override is merged in. The outputs are what podup 7.0.0 printed
//! for `config --format json`.

use super::super::mounts::parse_host_binary_mounts;
use super::host_binary_services;

const MOUNTED: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"x:1","networks":["default"],"ports":["25:25"],"volumes":["/usr/bin/epistle:/usr/bin/epistle:ro","/etc/a:/etc/a:ro","/srv/x:/srv/x"]}}}"#;

const OVERRIDE_REMOVED_THE_MOUNT: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"x:1","networks":["default"],"ports":["25:25"],"volumes":["/srv/x:/srv/x"]}}}"#;

const NO_VOLUMES: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"x:1","networks":["default"],"ports":["25:25"]}}}"#;

const OTHER_SOURCE_ON_THE_PATH: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"x:1","networks":["default"],"ports":["25:25"],"volumes":["/opt/epistle:/usr/bin/epistle:ro","/etc/a:/etc/a:ro"]}}}"#;

const LONG_FORM_MOUNT: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"x:1","networks":["default"],"ports":["25:25"],"volumes":[{"read_only":true,"source":"/usr/bin/epistle","target":"/usr/bin/epistle","type":"bind"}]}}}"#;

const OTHER_IMAGE_STILL_MOUNTED: &str = r#"{"name":"t","networks":{"default":{"name":"t_default"}},"services":{"mail":{"image":"other:2","networks":["default"],"ports":["25:25"],"volumes":["/usr/bin/epistle:/usr/bin/epistle:ro","/etc/a:/etc/a:ro"]}}}"#;

#[test]
fn a_short_mount_of_the_host_binary_on_its_own_path_is_kept() {
	assert_eq!(
		parse_host_binary_mounts(MOUNTED, &["mail"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
}

#[test]
fn a_definition_without_the_mount_is_dropped() {
	assert_eq!(
		parse_host_binary_mounts(OVERRIDE_REMOVED_THE_MOUNT, &["mail"]),
		Ok(Vec::new())
	);
}

#[test]
fn a_definition_without_volumes_is_dropped() {
	assert_eq!(
		parse_host_binary_mounts(NO_VOLUMES, &["mail"]),
		Ok(Vec::new())
	);
}

#[test]
fn another_source_on_the_path_does_not_count() {
	assert_eq!(
		parse_host_binary_mounts(OTHER_SOURCE_ON_THE_PATH, &["mail"]),
		Ok(Vec::new())
	);
}

#[test]
fn a_long_form_mount_of_the_host_binary_is_kept() {
	assert_eq!(
		parse_host_binary_mounts(LONG_FORM_MOUNT, &["mail"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
}

#[test]
fn a_changed_image_alone_does_not_drop_the_mount() {
	assert_eq!(
		parse_host_binary_mounts(OTHER_IMAGE_STILL_MOUNTED, &["mail"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
}

#[test]
fn a_candidate_without_a_service_is_not_included() {
	assert_eq!(
		parse_host_binary_mounts(MOUNTED, &["mail", "certs"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
}

#[test]
fn the_kept_services_follow_the_order_of_the_candidates() {
	let both = r#"{"services":{"mail":{"volumes":["/usr/bin/epistle:/usr/bin/epistle"]},"certs":{"volumes":["/usr/bin/epistle:/usr/bin/epistle:ro"]}}}"#;
	assert_eq!(
		parse_host_binary_mounts(both, &["certs", "mail"]),
		Ok(vec![
			("certs", "/usr/bin/epistle".to_string()),
			("mail", "/usr/bin/epistle".to_string())
		])
	);
}

#[test]
fn output_without_services_is_an_error() {
	assert_eq!(
		parse_host_binary_mounts("{}", &["mail"]),
		Err("podup config output has no services".to_string())
	);
}

#[test]
fn output_that_is_not_json_is_an_error() {
	let error = parse_host_binary_mounts("not json", &["mail"]).expect_err("not JSON");
	assert!(error.starts_with("podup config output"), "{error}");
}

#[test]
fn the_merged_config_is_asked_with_the_override_and_its_mounts_are_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let compose = dir.path().join("compose.yaml");
	let override_file = dir.path().join("compose.override.yaml");
	let json = dir.path().join("config.json");
	let args = dir.path().join("args.txt");
	std::fs::write(&override_file, "services: {}\n").expect("override");
	std::fs::write(&json, MOUNTED).expect("config output");
	// `sh -f <compose>` runs the compose file as the podup stand-in, and `$0`
	// is that file: the stand-in records its arguments the way podup gets them.
	std::fs::write(
		&compose,
		format!(
			"printf '%s\\n' 'podup: a warning' >&2\nprintf '%s\\n' \"-f $0 $*\" > '{}'\ncat '{}'\n",
			args.display(),
			json.display()
		),
	)
	.expect("stand-in");
	assert_eq!(
		host_binary_services("sh", &compose, &["mail"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
	let recorded = std::fs::read_to_string(&args).expect("recorded arguments");
	assert_eq!(
		recorded.trim_end(),
		format!(
			"-f {} -f {} config --format json",
			compose.display(),
			override_file.display()
		)
	);
}

#[test]
fn a_failing_podup_config_is_reported() {
	let dir = tempfile::tempdir().expect("tempdir");
	let compose = dir.path().join("compose.yaml");
	std::fs::write(&compose, "exit 1\n").expect("stand-in");
	let error = host_binary_services("sh", &compose, &["mail"]).expect_err("exit 1");
	assert!(error.contains("podup config exited with"), "{error}");
}

#[test]
fn the_host_binary_bound_on_another_path_is_kept_with_that_path() {
	let other =
		r#"{"services":{"mail":{"volumes":["/usr/bin/epistle:/usr/local/bin/epistle:ro"]}}}"#;
	assert_eq!(
		parse_host_binary_mounts(other, &["mail"]),
		Ok(vec![("mail", "/usr/local/bin/epistle".to_string())])
	);
}

#[test]
fn the_binary_on_its_own_path_is_preferred() {
	let both = r#"{"services":{"mail":{"volumes":["/usr/bin/epistle:/opt/e:ro","/usr/bin/epistle:/usr/bin/epistle:ro"]}}}"#;
	assert_eq!(
		parse_host_binary_mounts(both, &["mail"]),
		Ok(vec![("mail", "/usr/bin/epistle".to_string())])
	);
}
