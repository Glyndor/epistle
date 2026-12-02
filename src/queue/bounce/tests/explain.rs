use super::*;
use crate::queue::client::DeliveryError;
use crate::queue::local_failure::LocalFailure;
use std::time::{Duration, UNIX_EPOCH};

fn original() -> &'static [u8] {
	b"From: alice@example.org\r\nSubject: hi\r\n\r\nsecret body\r\n"
}

fn failure_body(reason: &str, expired: bool) -> String {
	let recipient = ReportRecipient {
		expired,
		..ReportRecipient::new("bob@elsewhere.example", reason)
	};
	let report = build_failed(
		"mail.example.org",
		"alice@example.org",
		&[recipient],
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("failure built");
	String::from_utf8(report.data).expect("utf-8")
}

fn warning_body(reason: &str, plan: Option<&RetryPlan>) -> String {
	let warning = build_delay_warning(
		"mail.example.org",
		"alice@example.org",
		&[ReportRecipient::new("bob@elsewhere.example", reason)],
		plan,
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("warning built");
	String::from_utf8(warning.data).expect("utf-8")
}

/// The text part of a report, decoded from base64 when it is encoded.
fn text_part(body: &str) -> String {
	const HEADER: &str = "Content-Type: text/plain; charset=utf-8\r\n";
	let start = body.find(HEADER).expect("text part") + HEADER.len();
	let rest = &body[start..];
	let (headers, content) = rest.split_once("\r\n\r\n").expect("part headers");
	let content = &content[..content.find("\r\n--").expect("part end")];
	if headers.contains("Content-Transfer-Encoding: base64") {
		let joined: String = content.split("\r\n").collect();
		let bytes = base64::engine::general_purpose::STANDARD
			.decode(joined)
			.expect("valid base64");
		String::from_utf8(bytes).expect("utf-8 text")
	} else {
		content.to_string()
	}
}

#[test]
fn each_failure_class_has_its_sentence_and_keeps_the_answer() {
	let cases = [
		(
			"550 5.1.1 no such user",
			"The address does not exist or cannot receive mail. Check the address, including the part after the @.",
		),
		(
			"552 5.2.2 mailbox full",
			"The mailbox is full. Send it again later or reach the person another way.",
		),
		(
			"550 5.7.1 rejected by policy",
			"The receiving side refused the message by its rules (sender authentication, reputation or content). Ask your mail administrator to check it.",
		),
		(
			"552 5.3.4 message too big",
			"The message is larger than the receiving side accepts. Send it again smaller, for example without the large attachment.",
		),
		(
			"554 something odd",
			"See the answer above for the details, or ask your mail administrator.",
		),
	];
	for (reason, sentence) in cases {
		let body = failure_body(reason, false);
		assert!(body.contains(reason), "{body}");
		assert!(body.contains(sentence), "{body}");
	}
}

#[test]
fn an_empty_reason_gets_its_own_sentence_and_no_blank_line() {
	let body = failure_body("", false);
	assert!(
		body.contains("This server could not deliver it. Ask your mail administrator."),
		"{body}"
	);
	assert!(!body.contains("\r\n      \r\n"), "{body}");
	let body = warning_body("", None);
	assert!(body.contains("It has not been tried yet."), "{body}");
	assert!(!body.contains("\r\n      \r\n"), "{body}");
}

#[test]
fn a_local_tls_failure_gets_the_secure_connection_sentence_not_the_policy_one() {
	let DeliveryError::Transient(reason) =
		LocalFailure::TlsRequired.transient("mx.example.org", "no STARTTLS")
	else {
		panic!("a local failure is transient");
	};
	assert!(reason.starts_with("4.7.10 "), "{reason}");
	let body = failure_body(&reason, false);
	assert!(
		body.contains(
			"This server could not open a connection secure enough for this message, so it was not handed over. Ask your mail administrator to check it."
		),
		"{body}"
	);
	assert!(!body.contains("refused the message by its rules"), "{body}");
	let warning = warning_body(&reason, None);
	assert!(
		warning
			.contains("This server cannot yet open a connection secure enough for this message."),
		"{warning}"
	);
}

#[test]
fn a_local_network_failure_gets_the_reach_sentence() {
	let DeliveryError::Transient(reason) =
		LocalFailure::Unreachable.transient("mx.example.org", "timed out")
	else {
		panic!("a local failure is transient");
	};
	assert!(reason.starts_with("4.4.1 "), "{reason}");
	let body = failure_body(&reason, false);
	assert!(
		body.contains(
			"This server could not reach the receiving side. Check the address, or send it again later."
		),
		"{body}"
	);
}

#[test]
fn an_expired_recipient_says_the_time_ran_out() {
	let body = failure_body("451 4.4.1 connection timed out", true);
	assert!(
		body.contains("\r\n      The time limit for delivering it ran out.\r\n"),
		"{body}"
	);
	let body = failure_body("451 4.4.1 connection timed out", false);
	assert!(!body.contains("time limit"), "{body}");
}

#[test]
fn a_delay_warning_gives_the_cause_and_the_schedule() {
	let plan = RetryPlan {
		next_attempt: Some(UNIX_EPOCH + Duration::from_secs(1_780_662_896)),
		give_up: UNIX_EPOCH + Duration::from_secs(1_780_749_296),
	};
	let body = warning_body("451 4.2.2 over quota", Some(&plan));
	assert!(body.contains("The mailbox is full for now."), "{body}");
	assert!(body.contains("Next attempt: "), "{body}");
	assert!(
		body.contains("Later attempts are spaced further apart."),
		"{body}"
	);
	assert!(body.contains("stops trying no earlier than "), "{body}");
	assert!(!body.contains("Send it again later"), "{body}");
}

#[test]
fn a_delay_warning_without_a_next_attempt_omits_that_line() {
	let plan = RetryPlan {
		next_attempt: None,
		give_up: UNIX_EPOCH + Duration::from_secs(1_780_749_296),
	};
	let body = warning_body("451 4.2.2 over quota", Some(&plan));
	assert!(!body.contains("Next attempt:"), "{body}");
	assert!(body.contains("stops trying no earlier than "), "{body}");
}

#[test]
fn a_long_multibyte_answer_is_cut_without_breaking_a_character() {
	let reason = format!("550 5.1.1 {}", "€".repeat(2000));
	let report = build_failed(
		"mail.example.org",
		"alice@example.org",
		&[ReportRecipient::new("bob@elsewhere.example", &reason)],
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("failure built");
	let body = String::from_utf8(report.data).expect("valid UTF-8");
	assert!(
		body.split("\r\n").all(|line| line.len() <= 998),
		"a line passes 998 bytes"
	);
	assert!(body.contains("Content-Transfer-Encoding: base64"), "{body}");
	assert!(!body.contains("8bit"), "{body}");
}

#[test]
fn a_non_ascii_remote_answer_is_base64_in_the_text_and_7bit_in_the_status() {
	let recipient = ReportRecipient {
		remote: Some("mx.exämple.org".to_string()),
		..ReportRecipient::new("bob@elsewhere.example", "550 5.1.1 no such user €")
	};
	let report = build_failed(
		"mail.example.org",
		"alice@example.org",
		&[recipient],
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("failure built");
	let body = String::from_utf8(report.data).expect("utf-8");
	assert!(body.contains("Content-Transfer-Encoding: base64"), "{body}");
	assert!(text_part(&body).contains('€'), "{body}");
	let status_start = body
		.find("Content-Type: message/delivery-status")
		.expect("status part");
	let status_end = body
		.find("Content-Type: message/rfc822-headers")
		.expect("headers part");
	let status = &body[status_start..status_end];
	assert!(status.is_ascii(), "{status}");
	assert!(status.contains("550 5.1.1 no such user ?"), "{status}");
	assert!(
		status.contains("Remote-MTA: dns; mx.ex?mple.org"),
		"{status}"
	);
}

#[test]
fn an_ascii_report_declares_utf8_without_encoding() {
	let body = failure_body("550 5.1.1 no such user", false);
	assert!(
		body.contains("Content-Type: text/plain; charset=utf-8"),
		"{body}"
	);
	assert!(!body.contains("Content-Transfer-Encoding"), "{body}");
}
