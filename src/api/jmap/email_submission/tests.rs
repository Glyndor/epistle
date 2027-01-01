//! The wire shape of a refusal: its `type`, its `description` when it has
//! one, and the property `invalidRecipients` carries beside its type.

use serde_json::json;

use super::Refusal;
use crate::util::address_reason::list::Malformed;

#[test]
fn a_refusal_without_a_description_is_only_its_type() {
	assert_eq!(
		Refusal::from("noRecipients").to_json(),
		json!({ "type": "noRecipients" })
	);
}

#[test]
fn a_refusal_without_a_property_is_its_type_and_description() {
	let refusal = Refusal {
		kind: "tooManyRecipients",
		description: Some("too many recipients (3 > 2)".to_string()),
		property: None,
	};
	assert_eq!(
		refusal.to_json(),
		json!({
			"type": "tooManyRecipients",
			"description": "too many recipients (3 > 2)",
		})
	);
}

#[test]
fn an_unknown_local_recipient_carries_that_one_address() {
	assert_eq!(
		Refusal::invalid_recipients("ghost@example.org").to_json(),
		json!({
			"type": "invalidRecipients",
			"description": "ghost@example.org does not exist on this server.",
			"invalidRecipients": ["ghost@example.org"],
		})
	);
}

#[test]
fn a_malformed_list_names_every_address_that_does_not_parse() {
	let malformed = Malformed::of(["good@example.org", "not-an-address", "x y@example.org"])
		.expect("two addresses do not parse");
	assert_eq!(
		Refusal::not_valid_addresses(&malformed).to_json(),
		json!({
			"type": "invalidRecipients",
			"description": "not a valid address: not-an-address, x y@example.org.",
			"invalidRecipients": ["not-an-address", "x y@example.org"],
		})
	);
}
