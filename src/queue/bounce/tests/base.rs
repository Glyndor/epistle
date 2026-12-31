use super::*;
use std::time::{Duration, UNIX_EPOCH};

fn original() -> &'static [u8] {
	b"From: alice@example.org\r\nSubject: hi\r\n\r\nsecret body\r\n"
}

#[test]
fn builds_bounce_to_the_sender() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["bob@elsewhere.example".to_string()],
		"550 5.1.1 no such user",
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("bounce built");

	assert_eq!(bounce.reverse_path, "");
	assert_eq!(bounce.recipients, vec!["alice@example.org".to_string()]);
	let body = String::from_utf8(bounce.data).expect("ascii");
	assert!(body.contains("MAILER-DAEMON@mail.example.org"), "{body}");
	assert!(body.contains("bob@elsewhere.example"), "{body}");
	assert!(body.contains("550 5.1.1 no such user"), "{body}");
	assert!(body.contains("Subject: hi"), "{body}");
	// The original body must not leak into the bounce.
	assert!(!body.contains("secret body"), "{body}");
	assert!(body.contains("Auto-Submitted: auto-generated"), "{body}");
}

#[test]
fn produces_rfc3464_delivery_status() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["bob@elsewhere.example".to_string()],
		"550 5.1.1 no such user",
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");

	assert!(
		body.contains("Content-Type: multipart/report; report-type=delivery-status"),
		"{body}"
	);
	assert!(
		body.contains("Content-Type: message/delivery-status"),
		"{body}"
	);
	assert!(
		body.contains("Reporting-MTA: dns; mail.example.org"),
		"{body}"
	);
	assert!(
		body.contains("Final-Recipient: rfc822; bob@elsewhere.example"),
		"{body}"
	);
	assert!(body.contains("Action: failed"), "{body}");
	// Enhanced status extracted from the reason.
	assert!(body.contains("Status: 5.1.1"), "{body}");
	assert!(
		body.contains("Diagnostic-Code: smtp; 550 5.1.1 no such user"),
		"{body}"
	);
	assert!(
		body.contains("Content-Type: message/rfc822-headers"),
		"{body}"
	);
	// The closing boundary terminates the report.
	assert!(body.trim_end().ends_with("--"), "{body}");
}

#[test]
fn defaults_status_when_reason_has_no_code() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["b@c.example".to_string()],
		"connection timed out",
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");
	assert!(body.contains("Status: 5.0.0"), "{body}");
}

#[test]
fn reports_each_failed_recipient() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["b@c.example".to_string(), "d@e.example".to_string()],
		"550 5.2.1 mailbox disabled",
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");
	assert_eq!(
		body.matches("Final-Recipient: rfc822;").count(),
		2,
		"{body}"
	);
}

#[test]
fn delay_warning_is_transient_and_keeps_retrying() {
	let warning = build_delay_warning(
		"mail.example.org",
		"alice@example.org",
		&[ReportRecipient::new(
			"bob@elsewhere.example",
			"451 4.4.1 connection timed out",
		)],
		None,
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("warning built");
	assert_eq!(warning.reverse_path, "");
	let body = String::from_utf8(warning.data).expect("ascii");
	assert!(body.contains("Action: delayed"), "{body}");
	assert!(body.contains("Status: 4.4.1"), "{body}");
	assert!(
		body.contains("Subject: Delivery Status Notification (Delay)"),
		"{body}"
	);
	assert!(body.contains("retried"), "{body}");
	// A delayed report must never be returned for a bounce.
	assert!(
		build_delay_warning(
			"h.example",
			"",
			&[ReportRecipient::new("x@y.example", "r")],
			None,
			original(),
			UNIX_EPOCH,
			true,
			true,
		)
		.is_none()
	);
}

#[test]
fn sanitizes_crlf_in_reason_to_prevent_header_injection() {
	// A hostile/compromised remote MTA returns a reply whose line contains a
	// CRLF and a forged header. It must not appear as a real header (or any
	// new line) in the DSN we generate.
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["bob@elsewhere.example".to_string()],
		"550 rejected\r\nBcc: attacker@evil.example\r\nX-Injected: yes",
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");
	// The injected header must never appear at the start of a line.
	assert!(!body.contains("\r\nBcc: attacker@evil.example"), "{body}");
	assert!(!body.contains("\r\nX-Injected: yes"), "{body}");
	// The control characters are flattened to spaces, so the reason text is
	// still present on a single line.
	assert!(
		body.contains("550 rejected  Bcc: attacker@evil.example  X-Injected: yes"),
		"{body}"
	);
}

#[test]
fn caps_reason_length() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["bob@elsewhere.example".to_string()],
		&"x".repeat(5_000),
		original(),
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");
	// The reason appears twice (header + text part); each is capped to 512.
	assert!(!body.contains(&"x".repeat(513)), "reason not capped");
}

#[test]
fn never_bounces_a_bounce() {
	assert!(
		build(
			"mail.example.org",
			"",
			&["x@example.org".to_string()],
			"reason",
			original(),
			UNIX_EPOCH,
			true,
			true,
		)
		.is_none()
	);
}

#[test]
fn caps_quoted_headers() {
	let mut huge = b"From: a@example.org\r\n".to_vec();
	huge.extend(std::iter::repeat_n(b'x', 100_000));
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["b@c.example".to_string()],
		"reason",
		&huge,
		UNIX_EPOCH,
		true,
		true,
	)
	.expect("bounce built");
	assert!(bounce.data.len() < 10_000);
}

/// The `Auto-Submitted` fields of the bounce's own header block, not of the
/// original headers it quotes further down.
fn own_auto_submitted(data: &[u8]) -> Vec<String> {
	let text = String::from_utf8(data.to_vec()).expect("ascii");
	let (head, _) = text.split_once("\r\n\r\n").expect("header block");
	head.lines()
		.filter(|line| line.to_ascii_lowercase().starts_with("auto-submitted:"))
		.map(str::to_string)
		.collect()
}

/// A message an API key marked `Auto-Submitted: auto-generated` bounces with
/// the bounce's own setting, never with what the sender's key wrote.
#[test]
fn bounce_keeps_its_own_auto_submitted_value() {
	let sent =
		b"From: alice@example.org\r\nSubject: hi\r\nAuto-Submitted: auto-generated\r\n\r\nbody\r\n";
	let build_with = |system_auto_submitted| {
		build(
			"mail.example.org",
			"alice@example.org",
			&["bob@elsewhere.example".to_string()],
			"550 5.1.1 no such user",
			sent,
			UNIX_EPOCH + Duration::from_secs(1_780_662_896),
			system_auto_submitted,
			true,
		)
		.expect("bounce built")
	};
	assert_eq!(
		own_auto_submitted(&build_with(false).data),
		Vec::<String>::new(),
		"the original's header must not become the bounce's"
	);
	assert_eq!(
		own_auto_submitted(&build_with(true).data),
		vec!["Auto-Submitted: auto-generated".to_string()]
	);
}

/// The report text of a failure of `recipient` with `reason`, built at the
/// fixed time the other tests use.
fn report_text(recipient: &str, reason: &str) -> String {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&[recipient.to_string()],
		reason,
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("bounce built");
	String::from_utf8(bounce.data).expect("ascii")
}

/// The delivery-status part of a report, up to the part after it.
fn delivery_status_part(body: &str) -> &str {
	let part = body
		.split("Content-Type: message/delivery-status\r\n\r\n")
		.nth(1)
		.expect("the delivery-status part");
	part.split("\r\n--").next().unwrap_or(part)
}

#[test]
fn the_delivery_status_part_is_seven_bit_for_a_non_ascii_recipient() {
	let body = report_text("josé@example.org", "550 5.1.1 no such user");
	let part = delivery_status_part(&body);
	assert!(part.is_ascii(), "not 7-bit clean: {part}");
	assert!(
		part.contains("Final-Recipient: utf-8; jos\\x{E9}@example.org\r\n"),
		"{part}"
	);
}

#[test]
fn an_ascii_recipient_keeps_its_final_recipient_line() {
	let body = report_text("bob@elsewhere.example", "550 5.1.1 no such user");
	let part = delivery_status_part(&body);
	assert!(
		part.contains("Final-Recipient: rfc822; bob@elsewhere.example\r\n"),
		"{part}"
	);
}

#[test]
fn a_non_ascii_local_diagnostic_is_seven_bit() {
	let body = report_text(
		"bob@elsewhere.example",
		"4.4.1 the mail server josé.example could not be reached",
	);
	let part = delivery_status_part(&body);
	assert!(part.is_ascii(), "not 7-bit clean: {part}");
	assert!(
		part.contains(
			"Diagnostic-Code: X-epistle; the mail server jos?.example could not be reached\r\n"
		),
		"{part}"
	);
}

#[test]
fn a_recipient_above_the_bmp_is_written_as_its_code_point() {
	let body = report_text("\u{1F600}@example.org", "550 5.1.1 no such user");
	let part = delivery_status_part(&body);
	assert!(part.is_ascii(), "not 7-bit clean: {part}");
	assert!(
		part.contains("Final-Recipient: utf-8; \\x{1F600}@example.org\r\n"),
		"{part}"
	);
}

#[test]
fn two_builds_of_the_same_failure_share_a_message_id() {
	let first = report_text("bob@elsewhere.example", "550 5.1.1 no such user");
	let second = report_text("bob@elsewhere.example", "550 5.1.1 no such user");
	let id = |body: &str| -> String {
		body.lines()
			.find_map(|line| line.strip_prefix("Message-ID: "))
			.expect("a Message-ID")
			.to_string()
	};
	assert!(id(&first).starts_with('<'), "{}", id(&first));
	assert!(id(&first).ends_with("@mail.example.org>"), "{}", id(&first));
	assert_eq!(id(&first), id(&second));
	assert_eq!(
		first
			.lines()
			.filter(|l| l.starts_with("Message-ID:"))
			.count(),
		1
	);
}

#[test]
fn another_recipient_or_a_delay_report_has_another_message_id() {
	let failed = report_text("bob@elsewhere.example", "550 5.1.1 no such user");
	let other = report_text("carol@elsewhere.example", "550 5.1.1 no such user");
	let id = |body: &str| -> String {
		body.lines()
			.find_map(|line| line.strip_prefix("Message-ID: "))
			.expect("a Message-ID")
			.to_string()
	};
	assert_ne!(id(&failed), id(&other));

	let delayed = build_delay_warning(
		"mail.example.org",
		"alice@example.org",
		&[ReportRecipient::new(
			"bob@elsewhere.example",
			"451 4.3.0 try later",
		)],
		None,
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("delay warning built");
	let delayed = String::from_utf8(delayed.data).expect("ascii");
	assert_ne!(id(&failed), id(&delayed));
}

#[test]
fn final_recipient_escapes_plus_and_equals_in_the_utf8_form() {
	assert_eq!(
		final_recipient("josé+x=@example.org"),
		"utf-8; jos\\x{E9}\\x{2B}x\\x{3D}@example.org"
	);
	assert_eq!(
		final_recipient("ál+ice@example.org"),
		"utf-8; \\x{E1}l\\x{2B}ice@example.org"
	);
	// An ASCII address is written as it is, `+` and `=` included.
	assert_eq!(
		final_recipient("a+b=@example.org"),
		"rfc822; a+b=@example.org"
	);
}

#[test]
fn report_id_ignores_recipient_order_and_duplicates_and_follows_the_report() {
	let id = |kind: Kind, path: &str, recipients: &[&str], headers: &str| {
		let list: Vec<ReportRecipient> = recipients
			.iter()
			.map(|recipient| ReportRecipient::new(recipient, "550 5.1.1 no such user"))
			.collect();
		report_message_id(kind, "mail.example.org", path, &list, headers)
	};
	let base = ["bob@elsewhere.example", "carol@elsewhere.example"];
	let first = id(Kind::Failed, "alice@example.org", &base, "Subject: hi\r\n");
	assert_eq!(
		first,
		id(
			Kind::Failed,
			"alice@example.org",
			&["carol@elsewhere.example", "bob@elsewhere.example"],
			"Subject: hi\r\n"
		),
		"the same recipients in another order"
	);
	assert_eq!(
		first,
		id(
			Kind::Failed,
			"alice@example.org",
			&[base[0], base[1], base[0]],
			"Subject: hi\r\n"
		),
		"a duplicate recipient"
	);
	assert_ne!(
		first,
		id(Kind::Delayed, "alice@example.org", &base, "Subject: hi\r\n"),
		"another kind"
	);
	assert_ne!(
		first,
		id(
			Kind::Failed,
			"alice@example.org",
			&base[..1],
			"Subject: hi\r\n"
		),
		"another recipient set"
	);
	assert_ne!(
		first,
		id(
			Kind::Failed,
			"alice@example.org",
			&base,
			"Subject: other\r\n"
		),
		"other original headers"
	);
}

#[test]
fn the_reply_of_a_relay_is_reported_without_the_step() {
	let bounce = build(
		"mail.example.org",
		"alice@example.org",
		&["bob@elsewhere.example".to_string()],
		"relay authentication failed: 535 5.7.8 rejected",
		original(),
		UNIX_EPOCH + Duration::from_secs(1_780_662_896),
		true,
		true,
	)
	.expect("bounce built");
	let body = String::from_utf8(bounce.data).expect("ascii");
	assert!(body.contains("Status: 5.7.8"), "{body}");
	assert!(
		body.contains("Diagnostic-Code: smtp; 535 5.7.8 rejected"),
		"{body}"
	);
}
