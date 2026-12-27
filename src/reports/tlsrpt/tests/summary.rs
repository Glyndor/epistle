use super::*;

fn report() -> TlsReport {
	parse(br#"{"organization-name":"org","date-range":{"start-datetime":"0","end-datetime":"1"},"report-id":"r","policies":[{"policy":{"policy-type":"sts","policy-domain":"example.org"},"summary":{"total-successful-session-count":0,"total-failure-session-count":3},"failure-details":[{"result-type":"certificate-expired","sending-mta-ip":"192.0.2.1","receiving-mx-hostname":"mx.example.org","failed-session-count":3},{"result-type":"validation-failure","sending-mta-ip":"192.0.2.1","receiving-mx-hostname":"mx.example.org","failed-session-count":3}]}]}"#).expect("valid report")
}

#[test]
fn overlapping_failure_types_count_summary_sessions_once() {
	assert_eq!(
		report().failing_count(),
		3,
		"overlapping failure types must count only the policy summary sessions"
	);
}

#[test]
fn omitted_failure_details_still_count_summary_sessions() {
	let mut report = report();
	report.policies[0].failure_details.clear();
	assert_eq!(
		report.failing_count(),
		3,
		"missing failure details must retain the policy summary session count"
	);
}

fn report_with_count(count: &str) -> TlsReport {
	let json = format!(
		r#"{{"organization-name":"org","date-range":{{"start-datetime":"0","end-datetime":"1"}},"report-id":"r","policies":[{{"policy":{{"policy-type":"sts","policy-domain":"example.org"}},"summary":{{"total-successful-session-count":0,"total-failure-session-count":{count}}},"failure-details":[{{"result-type":"certificate-expired","sending-mta-ip":"192.0.2.1","receiving-mx-hostname":"mx.example.org","failed-session-count":{count}}}]}}]}}"#
	);
	parse(json.as_bytes()).expect("valid report")
}

/// A session count above the cap is stored as the cap when the report is
/// parsed, and a count below the cap is kept as it is.
#[test]
fn a_session_count_is_clamped_to_the_cap_when_parsed() {
	let capped = report_with_count("18446744073709551615");
	let policy = &capped.policies[0];
	assert_eq!(
		policy.summary.total_failure_session_count,
		bounds::MAX_COUNT
	);
	assert_eq!(
		policy.failure_details[0].failed_session_count,
		bounds::MAX_COUNT
	);
	assert_eq!(report_with_count("3").failing_count(), 3);
}
