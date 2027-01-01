//! The account-name rule and the name an address gives.

use super::*;

#[test]
fn a_dot_becomes_a_hyphen_and_capitals_are_lowered() {
	assert_eq!(derive("torre.control"), Ok("torre-control".to_string()));
	assert_eq!(derive("Torre.Control"), Ok("torre-control".to_string()));
	assert_eq!(derive("a.b.c"), Ok("a-b-c".to_string()));
	assert_eq!(derive("alice"), Ok("alice".to_string()));
}

#[test]
fn a_dot_at_the_start_at_the_end_or_twice_in_a_row_is_refused() {
	assert_eq!(derive(".torre"), Err(Fault::DotAtStart));
	assert_eq!(derive("torre."), Err(Fault::DotAtEnd));
	assert_eq!(derive("torre..control"), Err(Fault::DoubleDot));
	assert_eq!(derive("."), Err(Fault::DotAtStart));
}

#[test]
fn a_character_outside_the_rule_is_named() {
	assert_eq!(derive("a_b"), Err(Fault::BadChar('_')));
	assert_eq!(derive("a+b"), Err(Fault::BadChar('+')));
	assert_eq!(derive("josé"), Err(Fault::BadChar('é')));
	assert_eq!(derive("ñandú"), Err(Fault::BadChar('ñ')));
	let message = derive("a_b").unwrap_err().to_string();
	assert!(message.contains("'_'") && message.contains("lowercase letters, digits and hyphens"));
}

#[test]
fn a_leading_hyphen_an_empty_name_and_a_long_name_are_refused() {
	assert_eq!(derive("-a"), Err(Fault::LeadingHyphen));
	assert_eq!(derive(""), Err(Fault::Empty));
	assert_eq!(derive(&"a".repeat(64)), Ok("a".repeat(64)));
	assert_eq!(derive(&"a".repeat(65)), Err(Fault::TooLong(65)));
	assert_eq!(
		derive(&format!("{}.b", "a".repeat(63))),
		Err(Fault::TooLong(65))
	);
}

#[test]
fn the_stored_form_is_checked_without_converting_anything() {
	assert_eq!(check("torre-control"), Ok(()));
	assert_eq!(check("Torre"), Err(Fault::BadChar('T')));
	assert_eq!(check("torre.control"), Err(Fault::BadChar('.')));
	assert_eq!(check("-torre"), Err(Fault::LeadingHyphen));
	assert_eq!(check(""), Err(Fault::Empty));
	assert!(
		check("Torre")
			.unwrap_err()
			.to_string()
			.contains("capital letter")
	);
}

#[test]
fn two_addresses_that_differ_only_by_dot_or_hyphen_give_the_same_name() {
	// The collision `init` must detect: the rule alone cannot tell them apart.
	assert_eq!(derive("torre.control"), derive("torre-control"));
}

#[test]
fn the_messages_never_promise_a_conversion() {
	// The same text reaches the API, SCIM, config-check and migrations,
	// where nothing converts a capital letter; only init does, and it says
	// so itself.
	for c in ['A', 'É', '_', '+', 'é', ' '] {
		let text = Fault::BadChar(c).to_string();
		assert!(!text.contains("convert"), "{c:?}: {text}");
		assert!(!text.contains("init"), "{c:?}: {text}");
	}
	let outside = Fault::BadChar('É').to_string();
	assert!(outside.contains("outside ASCII"), "{outside}");
}

#[test]
fn the_dot_message_does_not_claim_init_converts_it() {
	// The same text reaches the API, SCIM, config-check and migrations,
	// where nothing turns a dot into a hyphen.
	let dot = Fault::BadChar('.').to_string();
	assert!(dot.contains("'.'") && dot.contains("use a hyphen"), "{dot}");
	assert!(!dot.contains("init"), "{dot}");
}

#[test]
fn a_refusal_names_the_value_the_rule_and_a_name_to_type() {
	assert_eq!(
		refusal("", &Fault::Empty),
		"account name must not be empty; for example \"torre-control\""
	);
	assert_eq!(
		refusal("a.b", &Fault::BadChar('.')),
		format!(
			"account name \"a.b\": {}; for example \"torre-control\"",
			Fault::BadChar('.')
		)
	);
}

#[test]
fn a_refusal_echoes_the_value_escaped_and_cut() {
	let line = refusal("a\nb\u{1b}[2J", &Fault::BadChar('\n'));
	assert!(!line.contains('\n') && !line.contains('\u{1b}'), "{line:?}");
	assert!(line.contains("a\\nb"), "{line}");
	let long = refusal(&"a".repeat(500), &Fault::TooLong(500));
	assert!(long.len() < 300, "{long}");
}

#[test]
fn a_name_shaped_like_a_uuid_is_refused_for_a_new_account_only() {
	let uuid = "123e4567-e89b-42d3-a456-426614174000";
	assert_eq!(check_new(uuid), Err(Fault::UuidShape));
	assert_eq!(derive(uuid), Err(Fault::UuidShape));
	// An account that already has the name is not refused by the stored form.
	assert_eq!(check(uuid), Ok(()));
	// Capitals are refused as capitals, before the shape is looked at.
	assert_eq!(
		check_new("123E4567-E89B-42D3-A456-426614174000"),
		Err(Fault::BadChar('E'))
	);
	assert!(has_uuid_shape("123E4567-E89B-42D3-A456-426614174000"));
	assert!(
		Fault::UuidShape.to_string().contains("UUID"),
		"the refusal names the shape"
	);
}

#[test]
fn names_near_the_uuid_shape_are_accepted() {
	for name in [
		"123e4567-e89b-42d3-a456-42661417400",
		"123e4567-e89b-42d3-a456-4266141740000",
		"123e4567-e89b-42d3-a456",
		"123e4567-e89b-42d3-a456-42661417400g",
		"123e4567e89b42d3a456426614174000",
		"torre-control",
	] {
		assert_eq!(check_new(name), Ok(()), "{name}");
	}
}

#[test]
fn a_new_account_cannot_take_the_name_of_the_folder_directory() {
	assert_eq!(check_new("by-id"), Err(Fault::Reserved));
	// An account that already has the name keeps it.
	assert_eq!(check("by-id"), Ok(()));
}
