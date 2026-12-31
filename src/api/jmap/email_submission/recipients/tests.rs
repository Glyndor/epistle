use serde_json::json;

use super::named;

fn to(addresses: &[String]) -> String {
	format!("To: {}\r\n", addresses.join(", "))
}

fn refused(result: Result<Vec<String>, super::Refusal>) -> String {
	match result {
		Ok(list) => panic!("accepted {} recipients", list.len()),
		Err(refusal) => refusal.description.unwrap_or_default(),
	}
}

#[test]
fn a_header_list_is_refused_at_the_first_recipient_past_the_limit() {
	let many: Vec<String> = (0..1_000).map(|n| format!("a{n}@b.test")).collect();
	assert_eq!(
		refused(named(None, &to(&many), 100)),
		"too many recipients (101 > 100)"
	);
}

#[test]
fn a_repeated_recipient_counts_once() {
	let mut many = vec!["a@b.test".to_string(); 500];
	many.push("a@B.TEST".to_string());
	many.push("A@b.test".to_string());
	let Ok(list) = named(None, &to(&many), 2) else {
		panic!("refused");
	};
	assert_eq!(list.len(), 2);
}

#[test]
fn an_envelope_list_past_the_limit_is_refused_with_its_length() {
	let rcpt: Vec<_> = (0..7).map(|_| json!({"email": "a@b.test"})).collect();
	let envelope = json!({ "rcptTo": rcpt });
	assert_eq!(
		refused(named(Some(&envelope), "", 5)),
		"too many recipients (7 > 5)"
	);
}

fn accepted(result: Result<Vec<String>, super::Refusal>) -> Vec<String> {
	match result {
		Ok(list) => list,
		Err(refusal) => panic!("refused: {:?}", refusal.description),
	}
}

#[test]
fn an_empty_envelope_list_names_nobody() {
	let envelope = json!({ "rcptTo": [] });
	let list = accepted(named(Some(&envelope), "To: a@b.test\r\n", 5));
	assert!(list.is_empty(), "{list:?}");
}

#[test]
fn resent_to_is_not_a_recipient() {
	let headers = "Resent-To: c@d.test\r\nTo: a@b.test\r\n";
	assert_eq!(accepted(named(None, headers, 5)), ["a@b.test"]);
}

#[test]
fn an_envelope_list_at_the_limit_is_accepted() {
	let envelope = json!({ "rcptTo": [{"email": "a@b.test"}, {"email": "c@d.test"}] });
	assert_eq!(
		accepted(named(Some(&envelope), "", 2)),
		["a@b.test", "c@d.test"]
	);
}

#[test]
fn a_list_past_the_limit_is_too_many_recipients() {
	let Err(refusal) = named(None, "To: a@b.test, c@d.test\r\n", 1) else {
		panic!("accepted");
	};
	assert_eq!(refusal.kind, "tooManyRecipients");
}

#[test]
fn a_message_without_address_headers_names_nobody() {
	let list = accepted(named(None, "Subject: x\r\n", 5));
	assert!(list.is_empty(), "{list:?}");
}

#[test]
fn an_envelope_list_that_is_a_string_leaves_the_headers_to_name_them() {
	let envelope = json!({ "rcptTo": "c@d.test" });
	assert_eq!(
		accepted(named(Some(&envelope), "To: a@b.test\r\n", 5)),
		["a@b.test"]
	);
}
