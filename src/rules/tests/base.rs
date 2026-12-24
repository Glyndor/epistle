use super::*;

fn rule(
	domain: Option<&str>,
	header: Option<(&str, &str)>,
	junk: bool,
	mailbox: Option<&str>,
) -> Rule {
	Rule {
		sender_domain: domain.map(String::from),
		header: header.map(|(n, _)| n.to_string()),
		header_contains: header.map(|(_, v)| v.to_string()),
		junk,
		mailbox: mailbox.map(String::from),
	}
}

const MSG: &[u8] =
	b"From: a@news.example\r\nList-Id: <discuss.news.example>\r\nSubject: hi\r\n\r\nbody\r\n";

#[test]
fn matches_sender_domain_case_insensitively() {
	let rules = vec![rule(Some("News.Example"), None, false, Some("Lists"))];
	let hit = evaluate(&rules, MSG, Some("news.example"), true).expect("match");
	assert_eq!(hit.mailbox.as_deref(), Some("Lists"));
}

#[test]
fn matches_header_substring() {
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	let hit = evaluate(&rules, MSG, None, false).expect("match");
	assert!(hit.junk);
}

#[test]
fn requires_all_conditions() {
	// Right header but wrong domain: no match.
	let rules = vec![rule(
		Some("other.example"),
		Some(("List-Id", "discuss")),
		false,
		Some("X"),
	)];
	assert!(evaluate(&rules, MSG, Some("news.example"), true).is_none());
}

#[test]
fn first_match_wins() {
	let rules = vec![
		rule(Some("news.example"), None, false, Some("First")),
		rule(Some("news.example"), None, false, Some("Second")),
	];
	assert_eq!(
		evaluate(&rules, MSG, Some("news.example"), true)
			.unwrap()
			.mailbox
			.as_deref(),
		Some("First")
	);
}

#[test]
fn missing_header_does_not_match() {
	let rules = vec![rule(None, Some(("X-Absent", "z")), true, None)];
	assert!(evaluate(&rules, MSG, None, false).is_none());
}

#[test]
fn unconditional_rule_never_matches() {
	let rules = vec![rule(None, None, true, Some("All"))];
	assert!(evaluate(&rules, MSG, Some("news.example"), true).is_none());
}

const VERIFIED: bool = true;
const UNVERIFIED: bool = false;

#[test]
fn mailbox_rule_needs_a_verified_sender() {
	let rules = vec![rule(Some("news.example"), None, false, Some("Lists"))];
	assert!(evaluate(&rules, MSG, Some("news.example"), VERIFIED).is_some());
	assert!(evaluate(&rules, MSG, Some("news.example"), UNVERIFIED).is_none());
}

#[test]
fn junk_rule_matches_the_claimed_domain_unverified() {
	let rules = vec![rule(Some("news.example"), None, true, None)];
	let hit = evaluate(&rules, MSG, Some("news.example"), UNVERIFIED).expect("match");
	assert!(hit.junk);
	assert!(evaluate(&rules, MSG, Some("other.example"), UNVERIFIED).is_none());
}

#[test]
fn junk_and_mailbox_rule_needs_a_verified_sender() {
	let rules = vec![rule(Some("news.example"), None, true, Some("Lists"))];
	assert!(evaluate(&rules, MSG, Some("news.example"), UNVERIFIED).is_none());
	let hit = evaluate(&rules, MSG, Some("news.example"), VERIFIED).expect("match");
	assert_eq!(hit.mailbox.as_deref(), Some("Lists"));
}

#[test]
fn a_rule_with_no_action_needs_a_verified_sender() {
	let rules = vec![rule(Some("news.example"), None, false, None)];
	assert!(evaluate(&rules, MSG, Some("news.example"), VERIFIED).is_some());
	assert!(evaluate(&rules, MSG, Some("news.example"), UNVERIFIED).is_none());
}

#[test]
fn unverified_mailbox_rule_falls_through_to_the_next_rule() {
	let rules = vec![
		rule(Some("news.example"), None, false, Some("Lists")),
		rule(None, Some(("List-Id", "discuss")), true, None),
	];
	let hit = evaluate(&rules, MSG, Some("news.example"), UNVERIFIED).expect("match");
	assert!(hit.junk);
}

#[test]
fn domain_case_is_ignored_for_junk_rules() {
	let rules = vec![rule(Some("NEWS.Example"), None, true, None)];
	assert!(evaluate(&rules, MSG, Some("news.EXAMPLE"), UNVERIFIED).is_some());
}

#[test]
fn header_rule_without_sender_condition_ignores_verification() {
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, MSG, None, UNVERIFIED).is_some());
	assert!(evaluate(&rules, MSG, None, VERIFIED).is_some());
}

#[test]
fn matches_a_folded_header_value() {
	let raw = b"Subject: alpha\r\n beta gamma\r\nFrom: a@b.example\r\n\r\nbody";
	let rules = vec![rule(None, Some(("Subject", "alpha beta")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn header_after_a_non_utf8_field_is_still_read() {
	let raw = b"X-Bad: \xff\xfe\r\nList-Id: <discuss.news.example>\r\n\r\nbody";
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn subject_after_a_non_utf8_field_is_still_read() {
	let raw = b"X-Bad: \xff\xfe\r\nSubject: hi\r\n\r\nbody";
	let rules = vec![rule(None, Some(("Subject", "hi")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn a_line_without_a_colon_does_not_hide_the_field_after_it() {
	let raw = b"X-Broken\r\nList-Id: <discuss.news.example>\r\n\r\nbody";
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn message_without_an_empty_line_is_read_to_its_end() {
	let raw = b"From: a@b.example\r\nList-Id: discuss";
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn lf_alone_ends_the_header_block() {
	let raw = b"From: a@b.example\nList-Id: discuss\n\nSubject: discuss\n";
	let rules = vec![rule(None, Some(("Subject", "discuss")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_none());
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn field_starting_past_one_mib_is_not_read() {
	let mut raw = b"X-Pad: ".to_vec();
	raw.extend(vec![b'a'; 1 << 20]);
	raw.extend_from_slice(b"\r\nList-Id: discuss\r\n\r\nbody");
	let rules = vec![rule(None, Some(("List-Id", "discuss")), true, None)];
	assert!(evaluate(&rules, &raw, None, UNVERIFIED).is_none());
}

#[test]
fn needle_past_sixty_four_kib_of_a_value_is_not_seen() {
	let mut raw = b"Subject: ".to_vec();
	raw.extend(vec![b'a'; 70 << 10]);
	raw.extend_from_slice(b"needle\r\n\r\nbody");
	let rules = vec![rule(None, Some(("Subject", "needle")), true, None)];
	assert!(evaluate(&rules, &raw, None, UNVERIFIED).is_none());
}

#[test]
fn folded_subject_is_capped_before_its_last_continuation() {
	let mut raw = b"Subject: ".to_vec();
	for _ in 0..70 {
		raw.extend_from_slice(b"\r\n ");
		raw.extend(vec![b'a'; 1000]);
	}
	raw.extend_from_slice(b"\r\n needle\r\n\r\nbody");
	let value = header_value(&raw, "Subject").expect("the field is read");
	assert!(value.len() <= 65536);
	assert!(!value.contains("needle"));
	let rules = vec![rule(None, Some(("Subject", "needle")), true, None)];
	assert!(evaluate(&rules, &raw, None, UNVERIFIED).is_none());
}

#[test]
fn matching_field_is_decoded_lossily_even_after_another_bad_field() {
	let raw = b"X-Bad: \xff\r\nSubject: caf\xff\r\n\r\nbody";
	assert_eq!(header_value(raw, "Subject").as_deref(), Some("caf\u{fffd}"));
	let rules = vec![rule(None, Some(("Subject", "caf")), true, None)];
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn a_rule_on_subject_does_not_match_an_x_subject_header() {
	let rules = vec![rule(None, Some(("Subject", "spam")), true, None)];
	let raw = b"X-Subject: spam\r\nFrom: a@b.example\r\n\r\nbody";
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_none());
	// The same rule does match the real Subject field.
	let raw = b"Subject: spam\r\n\r\nbody";
	assert!(evaluate(&rules, raw, None, UNVERIFIED).is_some());
}

#[test]
fn a_multibyte_value_across_the_cap_is_cut_at_a_character_boundary() {
	let kept = (64 << 10) - 1;
	let mut raw = b"Subject: ".to_vec();
	raw.extend(vec![b'a'; kept]);
	// Two bytes that straddle the 64 KiB cap.
	raw.extend_from_slice("é".as_bytes());
	raw.extend_from_slice(b"tail\r\n\r\nbody");
	let value = header_value(&raw, "Subject").expect("the field is read");
	assert_eq!(value, "a".repeat(kept));
	let rules = vec![rule(None, Some(("Subject", "tail")), true, None)];
	assert!(evaluate(&rules, &raw, None, UNVERIFIED).is_none());
}
