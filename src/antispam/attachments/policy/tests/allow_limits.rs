//! The cost of the allow lists on messages built to be expensive, and what
//! they answer for a message the inspection cannot finish.

use std::time::{Duration, Instant};

use super::*;

const DEADLINE: Duration = Duration::from_secs(5);
const MAX_PEAK: usize = 32 * 1024 * 1024;

/// A policy with long allow lists that name nothing the messages carry.
fn long_lists() -> Policy {
	Policy::from_config(
		&Attachments {
			mode: AttachmentMode::Quarantine,
			allow_mime_types: (0..256).map(|n| format!("application/x-{n}")).collect(),
			allow_only_extensions: (0..256).map(|n| format!("x{n}")).collect(),
			..Attachments::default()
		},
		8 << 20,
	)
	.expect("mode is not off")
}

fn checked(raw: &[u8]) -> Decision {
	let policy = long_lists();
	let started = Instant::now();
	let ((_, decision), peak) = crate::sieve::test_peak_bytes(|| policy.check(raw));
	let elapsed = started.elapsed();
	assert!(elapsed < DEADLINE, "took {elapsed:?}");
	assert!(peak > 0, "allocation probe recorded nothing");
	assert!(peak < MAX_PEAK, "held {peak} bytes");
	decision
}

fn parts(count: usize, headers: &str) -> Vec<u8> {
	let mut raw = String::from("Content-Type: multipart/mixed; boundary=z\r\n\r\n");
	for _ in 0..count {
		raw.push_str(&format!("--z\r\n{headers}\r\nx\r\n"));
	}
	raw.push_str("--z--\r\n");
	raw.into_bytes()
}

#[test]
fn many_parts_with_many_declared_types_are_judged_in_bounds() {
	let headers = "Content-Type: application/x-none; name=a.none\r\n".repeat(8);
	let decision = checked(&parts(900, &headers));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
}

#[test]
fn a_full_header_block_of_declarations_is_judged_in_bounds() {
	let headers = "Content-Type: a/b; name=a.none\r\n".repeat(1900);
	let decision = checked(&parts(4, &headers));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
}

#[test]
fn attached_multiparts_at_the_depth_limit_are_judged_in_bounds() {
	let mut raw = String::new();
	for level in 0..9 {
		raw.push_str(&format!(
			"Content-Type: multipart/mixed; boundary=\"d{level}\"\r\n\
			 Content-Disposition: attachment\r\n\r\n--d{level}\r\n"
		));
	}
	raw.push_str("Content-Type: multipart/mixed; boundary=z\r\n\r\n");
	for _ in 0..900 {
		raw.push_str("--z\r\nContent-Type: a/b\r\n\r\nx\r\n");
	}
	let decision = checked(raw.as_bytes());
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
}

#[test]
fn a_message_past_the_part_limit_is_held_not_passed() {
	let decision = checked(&parts(1200, "Content-Type: text/plain\r\n"));
	assert_eq!(decision.action, Action::Quarantine);
	assert!(decision.reasons.contains(&Reason::ScanLimit));
}

/// An attached multipart and everything in it is one attachment, whatever
/// the parts inside declare.
#[test]
fn the_parts_of_an_attached_multipart_are_attachments() {
	let raw = b"Content-Type: multipart/mixed; boundary=m\r\n\r\n\
		--m\r\nContent-Type: multipart/alternative; boundary=a\r\n\
		Content-Disposition: attachment\r\n\r\n\
		--a\r\nContent-Type: text/html\r\n\r\n<html><p>hello</p></html>\r\n\
		--a--\r\n--m--\r\n";
	let (_, decision) = long_lists().check(raw);
	assert!(decision.reasons.contains(&Reason::HtmlAttachment));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
}

/// The walker's part cap, each part with a header block full of names.
#[test]
fn a_thousand_parts_full_of_names_are_judged_in_time() {
	let headers = "Content-Disposition: attachment; filename=x.none\r\n".repeat(1300);
	let raw = parts(999, &headers);
	let policy = long_lists().with_timeout(Duration::from_secs(2));
	let started = Instant::now();
	let (_, decision) = policy.check(&raw);
	let elapsed = started.elapsed();
	assert!(elapsed < Duration::from_secs(15), "took {elapsed:?}");
	assert_eq!(
		decision.action,
		Action::Quarantine,
		"{:?}",
		decision.reasons
	);
}

#[test]
fn parts_the_lists_do_not_reach_in_time_are_a_scan_limit() {
	let raw = parts(3, "Content-Disposition: attachment; filename=a.x1\r\n");
	let policy = long_lists();
	let report = inspect(&raw, &policy.extensions, Budget::bytes(1 << 20));
	let decision = policy.decide_by(&report, &Overlay::default(), Some(Instant::now()));
	assert_eq!(decision.reasons, vec![Reason::ScanLimit]);
	assert_eq!(decision.action, Action::Quarantine);
}
