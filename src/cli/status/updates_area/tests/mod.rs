use super::*;
use crate::updates::tests::sample;

const DAY: u64 = 86_400;

fn found(releases: &[(&str, u64, bool)], checked_at: u64) -> State {
	State {
		index: Some(sample(10, releases)),
		checked_at: Some(checked_at),
		..State::default()
	}
}

#[test]
fn a_current_server_is_ok() {
	let report = verdict(&found(&[("1.0.0", 0, false)], 0), "1.0.0", DAY);
	assert_eq!(report.status, Level::Ok);
	assert!(report.detail.starts_with("up to date"), "{}", report.detail);
}

#[test]
fn a_newer_release_warns() {
	let report = verdict(&found(&[("1.1.0", 0, false)], 30 * DAY), "1.0.0", 30 * DAY);
	assert_eq!(report.status, Level::Warn);
	assert!(
		report.detail.contains("a release exists: 1.1.0"),
		"{}",
		report.detail
	);
}

#[test]
fn a_security_release_fails_only_after_seven_days() {
	let state = found(&[("1.0.1", 0, true)], 7 * DAY);
	assert_eq!(verdict(&state, "1.0.0", 7 * DAY).status, Level::Warn);
	assert_eq!(verdict(&state, "1.0.0", 7 * DAY + 1).status, Level::Fail);
}

#[test]
fn two_weeks_without_an_answer_warns_and_never_reads_as_up_to_date() {
	let answered = found(&[("1.0.0", 0, false)], 0);
	let never = State {
		failing_since: Some(0),
		..State::default()
	};
	for state in [answered, never] {
		let report = verdict(&state, "1.0.0", 14 * DAY);
		assert_eq!(report.status, Level::Warn);
		assert!(
			report.detail.starts_with("could not check since"),
			"{}",
			report.detail
		);
		assert!(!report.detail.contains("up to date"), "{}", report.detail);
	}
}

#[test]
fn before_the_first_check_nothing_is_claimed() {
	let report = verdict(&State::default(), "1.0.0", DAY);
	assert_eq!(report.status, Level::Ok);
	assert!(!report.detail.contains("up to date"), "{}", report.detail);
}

#[test]
fn a_latest_check_without_a_trusted_answer_reads_as_unknown() {
	let answered = State {
		failing_since: Some(DAY),
		..found(&[("1.0.0", 0, false)], 0)
	};
	let never = State {
		failing_since: Some(DAY),
		..State::default()
	};
	for state in [answered, never] {
		let report = verdict(&state, "1.0.0", 2 * DAY);
		assert_eq!(report.status, Level::Ok);
		assert!(report.detail.starts_with("unknown"), "{}", report.detail);
		assert!(!report.detail.contains("up to date"), "{}", report.detail);
	}
}

/// A list made at `published`, last checked at `checked_at`.
fn listed(published: u64, releases: &[(&str, u64, bool)], checked_at: u64) -> State {
	State {
		index: Some(sample(published, releases)),
		checked_at: Some(checked_at),
		..State::default()
	}
}

#[test]
fn a_list_180_days_old_is_up_to_date_and_names_its_day() {
	let state = listed(0, &[("1.0.0", 0, false)], 180 * DAY);
	let report = verdict(&state, "1.0.0", 180 * DAY);
	assert_eq!(report.status, Level::Ok);
	assert!(report.detail.starts_with("up to date"), "{}", report.detail);
	assert!(report.detail.ends_with("2026-09-21"), "{}", report.detail);
}

#[test]
fn a_list_one_second_older_than_180_days_is_unknown() {
	let state = listed(0, &[("1.0.0", 0, false)], 180 * DAY + 1);
	let report = verdict(&state, "1.0.0", 180 * DAY + 1);
	assert_eq!(report.status, Level::Ok);
	assert!(report.detail.starts_with("unknown"), "{}", report.detail);
	assert!(report.detail.contains("2026-09-21"), "{}", report.detail);
	assert!(!report.detail.contains("up to date"), "{}", report.detail);
}

#[test]
fn an_old_list_with_a_newer_release_still_warns() {
	let state = listed(0, &[("1.1.0", 0, false)], 180 * DAY + 1);
	let report = verdict(&state, "1.0.0", 180 * DAY + 1);
	assert_eq!(report.status, Level::Warn);
	assert!(
		report.detail.contains("a release exists: 1.1.0"),
		"{}",
		report.detail
	);
}
