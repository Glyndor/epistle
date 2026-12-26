//! What `epistle account remove` reports when the queue walk that follows the
//! removal of the row failed: the operator is told that the queue was not
//! walked again, and the JSON object carries the same fact.

use super::*;
use crate::directory_store::removal::Removed;

fn counts(late_walk_failed: bool) -> Removed {
	Removed {
		late_walk_failed,
		..Removed::default()
	}
}

/// What the report prints for `counts`, and the fields of its JSON object.
fn printed(counts: &Removed, json: bool) -> (String, serde_json::Value) {
	let mut out = Vec::new();
	let fields = {
		let mut report = crate::cli::json_out::Report::new(&mut out, json);
		report_removal(counts, "carol", &mut report)
	};
	(String::from_utf8(out).expect("utf8"), fields)
}

#[test]
fn a_removal_whose_queue_walk_failed_says_the_queue_was_not_walked_again() {
	for json in [false, true] {
		let (text, fields) = printed(&counts(true), json);
		assert_eq!(fields["late_walk_failed"], true, "json {json}");
		if !json {
			assert!(
				text.contains(
					"the queue was not walked again: messages queued meanwhile may still be delivered"
				),
				"{text}"
			);
		}
	}
}

#[test]
fn a_removal_whose_queue_walk_ended_says_nothing_of_it() {
	for json in [false, true] {
		let (text, fields) = printed(&counts(false), json);
		assert_eq!(fields["late_walk_failed"], false, "json {json}");
		assert!(!text.contains("not walked again"), "{text}");
	}
}
