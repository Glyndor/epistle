//! The services that run the host binary are restarted when `up` left them
//! alone, and the update is verified only once they run the installed one.

use super::*;

fn count(host: &Fake, call: &str) -> usize {
	host.calls.iter().filter(|made| *made == call).count()
}

fn at(host: &Fake, call: &str) -> usize {
	host.calls.iter().position(|made| made == call).unwrap()
}

#[test]
fn a_service_up_recreated_is_not_restarted_again() {
	let mut host = Fake {
		recreated: vec!["mail"],
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 0, "{:?}", host.calls);
}

#[test]
fn a_service_up_left_running_is_restarted_before_the_health_check() {
	let mut host = Fake::default();
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 1, "{:?}", host.calls);
	assert!(
		at(&host, "podup up -d") < at(&host, "podup restart mail")
			&& at(&host, "podup restart mail") < at(&host, "healthy mail"),
		"{:?}",
		host.calls
	);
}

#[test]
fn a_certs_container_up_left_running_is_restarted_too() {
	let mut host = Fake {
		certs: true,
		recreated: vec!["mail"],
		..Fake::default()
	};
	let mut plan = plan(false);
	plan.host_binary = vec!["mail", "certs"];
	execute(&mut host, &plan).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 0, "{:?}", host.calls);
	assert!(
		at(&host, "podup restart certs") < at(&host, "steady certs"),
		"{:?}",
		host.calls
	);
	assert_eq!(count(&host, "version certs"), 1, "{:?}", host.calls);
}

#[test]
fn a_service_up_creates_is_not_restarted() {
	let mut host = Fake {
		absent: vec!["mail"],
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 0, "{:?}", host.calls);
}

#[test]
fn a_start_time_that_cannot_be_read_beforehand_restarts_the_service() {
	let mut host = Fake {
		recreated: vec!["mail"],
		unreadable: 1,
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 1, "{:?}", host.calls);
}

#[test]
fn a_restart_that_leaves_the_old_start_fails_the_update() {
	let mut host = Fake {
		database: true,
		stuck: vec!["mail"],
		..Fake::default()
	};
	let error = execute(&mut host, &plan(true)).expect_err("mail never started again");
	assert!(
		error.contains("mail was not restarted") && error.contains("sudo epistle stack rollback"),
		"{error}"
	);
	assert_eq!(count(&host, "discard"), 0, "{:?}", host.calls);
	assert!(!host.calls.iter().any(|call| call.starts_with("images")));
}

#[test]
fn an_old_version_still_running_fails_the_update_and_keeps_what_rollback_needs() {
	let mut host = Fake {
		database: true,
		version: Some("0.0.1"),
		..Fake::default()
	};
	let error = execute(&mut host, &plan(true)).expect_err("the old binary answers");
	assert!(
		error.contains("mail runs epistle 0.0.1")
			&& error.contains(env!("CARGO_PKG_VERSION"))
			&& error.contains("sudo epistle stack rollback"),
		"{error}"
	);
	assert_eq!(count(&host, "discard"), 0, "{:?}", host.calls);
	assert!(!host.calls.iter().any(|call| call.starts_with("images")));
}

#[test]
fn a_version_that_cannot_be_asked_fails_the_update() {
	let mut host = Fake {
		database: true,
		fail: Some("version"),
		..Fake::default()
	};
	let error = execute(&mut host, &plan(true)).expect_err("no answer is not a pass");
	assert!(error.contains("version failed"), "{error}");
	assert_eq!(count(&host, "discard"), 0, "{:?}", host.calls);
}

#[test]
fn a_custom_image_is_neither_restarted_nor_asked_its_version() {
	let mut host = Fake::default();
	let mut plan = plan(false);
	plan.host_binary = Vec::new();
	execute(&mut host, &plan).unwrap();
	assert!(
		!host
			.calls
			.iter()
			.any(|call| call.starts_with("podup restart") || call.starts_with("version")),
		"{:?}",
		host.calls
	);
}

#[test]
fn a_restart_that_fails_offers_the_rollback() {
	let mut host = Fake {
		database: true,
		fail: Some("restart"),
		..Fake::default()
	};
	let error = execute(&mut host, &plan(true)).expect_err("the restart fails");
	assert!(
		error.contains("restart failed") && error.contains("sudo epistle stack rollback"),
		"{error}"
	);
	assert_eq!(count(&host, "discard"), 0, "{:?}", host.calls);
}

#[test]
fn a_reconnect_restart_that_fails_offers_the_rollback() {
	let mut host = Fake {
		database: true,
		superuser: true,
		recreated: vec!["mail"],
		fail: Some("restart"),
		..Fake::default()
	};
	let error = execute(&mut host, &plan(true)).expect_err("the restart fails");
	assert!(error.contains("sudo epistle stack rollback"), "{error}");
	assert_eq!(count(&host, "harden"), 1, "{:?}", host.calls);
}

#[test]
fn a_service_without_the_mount_is_neither_restarted_nor_checked() {
	let mut host = Fake {
		unmounted: vec!["mail"],
		version: Some("0.0.1"),
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 0, "{:?}", host.calls);
	assert_eq!(count(&host, "version mail"), 0, "{:?}", host.calls);
	assert!(
		host.logged
			.iter()
			.any(|line| line.contains("mail does not mount /usr/bin/epistle")),
		"{:?}",
		host.logged
	);
}

#[test]
fn only_the_service_without_the_mount_is_left_out() {
	let mut host = Fake {
		certs: true,
		unmounted: vec!["certs"],
		..Fake::default()
	};
	let mut plan = plan(false);
	plan.host_binary = vec!["mail", "certs"];
	execute(&mut host, &plan).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 1, "{:?}", host.calls);
	// Not restarted for the binary, but it still reads its configuration at
	// start, so `up` leaving it running means one restart for that.
	assert_eq!(count(&host, "podup restart certs"), 1, "{:?}", host.calls);
	assert_eq!(count(&host, "version mail"), 1, "{:?}", host.calls);
	assert_eq!(count(&host, "version certs"), 0, "{:?}", host.calls);
}

#[test]
fn a_definition_that_cannot_be_read_checks_every_service() {
	let mut host = Fake {
		fail: Some("mounts"),
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 1, "{:?}", host.calls);
	assert_eq!(count(&host, "version mail"), 1, "{:?}", host.calls);
	assert!(
		host.logged
			.iter()
			.any(|line| line.contains("cannot tell which services mount")),
		"{:?}",
		host.logged
	);
}

#[test]
fn a_binary_bound_elsewhere_is_checked_where_it_is_bound() {
	let mut host = Fake {
		bound_at: Some("/usr/local/bin/epistle"),
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert_eq!(count(&host, "podup restart mail"), 1, "{:?}", host.calls);
	assert_eq!(
		count(&host, "version mail /usr/local/bin/epistle"),
		1,
		"{:?}",
		host.calls
	);
}

/// `certs` reads its configuration at start. An earlier attempt may have
/// written the file and failed before the restart, so the second attempt, which
/// finds the file already current, still restarts a container `up` left alone,
/// even where it does not mount the host binary.
#[test]
fn a_certs_container_up_left_running_is_restarted_for_its_configuration() {
	let mut host = Fake {
		certs: true,
		recreated: vec!["mail"],
		..Fake::default()
	};
	let mut plan = plan(false);
	plan.host_binary = vec!["mail"];
	execute(&mut host, &plan).unwrap();
	assert_eq!(count(&host, "podup restart certs"), 1, "{:?}", host.calls);
	assert!(
		at(&host, "podup up -d") < at(&host, "podup restart certs")
			&& at(&host, "podup restart certs") < at(&host, "steady certs"),
		"{:?}",
		host.calls
	);
}

#[test]
fn a_certs_container_up_recreated_or_restarted_for_the_binary_is_restarted_once_at_most() {
	let mut plan = plan(false);
	plan.host_binary = vec!["mail"];
	let mut recreated = Fake {
		certs: true,
		recreated: vec!["mail", "certs"],
		..Fake::default()
	};
	execute(&mut recreated, &plan).unwrap();
	assert_eq!(
		count(&recreated, "podup restart certs"),
		0,
		"{:?}",
		recreated.calls
	);
	let mut with_binary = Fake {
		certs: true,
		recreated: vec!["mail"],
		..Fake::default()
	};
	let mut both = super::plan(false);
	both.host_binary = vec!["mail", "certs"];
	execute(&mut with_binary, &both).unwrap();
	assert_eq!(
		count(&with_binary, "podup restart certs"),
		1,
		"{:?}",
		with_binary.calls
	);
}

/// A compose file from before the split mounted the directory read-only lets
/// `mail` write data_dir: it is stopped before that directory is prepared.
#[test]
fn mail_is_stopped_before_the_certs_directory_is_prepared_when_nothing_protects_it() {
	let mut host = Fake {
		certs: true,
		mail_unprotected: true,
		recreated: vec!["mail"],
		..Fake::default()
	};
	execute(&mut host, &plan(false)).unwrap();
	assert!(
		at(&host, "podup stop mail") < at(&host, "keys"),
		"{:?}",
		host.calls
	);
	let mut protected = Fake {
		certs: true,
		recreated: vec!["mail"],
		..Fake::default()
	};
	execute(&mut protected, &plan(false)).unwrap();
	assert_eq!(
		count(&protected, "podup stop mail"),
		0,
		"{:?}",
		protected.calls
	);
}
