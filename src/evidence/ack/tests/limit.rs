//! The walk of one day goes past at most 64 acknowledged breaks: the 64th is
//! accepted, and a break after 64 is returned, acknowledged or not.

use crate::evidence::ack::{Operator, accepted_lines, acknowledge_at};
use crate::evidence::audit::tests::base::{DAY, Fixture};
use crate::evidence::chain::Chain;
use crate::evidence::day::Day;
use crate::evidence::test_support::{accepted, at};

fn operator() -> Operator {
	Operator::named("uid=0 sudo_user=admin host=mail")
}

/// Append `records` to `DAY+3` and give every line after the first a
/// previous hash that is not the hash before it: each line is a break.
fn break_every_line_after_the_first(fixture: &Fixture, records: u32) {
	let chain = Chain::open(fixture.root()).expect("chain");
	for n in 0..records {
		chain
			.append_at(at(DAY + 3, 1), accepted(n))
			.expect("append");
	}
	let path = chain.day_file(Day(DAY + 3));
	let text = std::fs::read_to_string(&path).expect("read");
	let key = "\"prev\":\"";
	let mut out = String::new();
	for (index, line) in text.lines().enumerate() {
		if index == 0 {
			out.push_str(line);
		} else {
			let start = line.find(key).expect("a prev field") + key.len();
			out.push_str(&line[..start]);
			out.push_str(&"0".repeat(64));
			out.push_str(&line[start + 64..]);
		}
		out.push('\n');
	}
	std::fs::write(&path, out).expect("write");
}

/// Acknowledge the breaks of `DAY+3` one by one, at most `max` of them.
/// Returns how many were acknowledged and how many lines the walk accepted,
/// or `None` when a break is still returned after `max`.
fn acknowledge_until_walked(fixture: &Fixture, max: usize) -> (usize, Option<usize>) {
	for count in 0..=max {
		match accepted_lines(fixture.root(), Day(DAY + 3), None) {
			Ok(lines) => return (count, Some(lines.len())),
			Err(_) if count == max => return (count, None),
			Err(found) => {
				acknowledge_at(
					fixture.root(),
					&fixture.key,
					&found,
					"restored from backup",
					&operator(),
					at(DAY + 3, 13),
				)
				.expect("acknowledge");
			}
		}
	}
	unreachable!("the loop returns at its last count")
}

#[test]
fn sixty_four_acknowledged_breaks_in_one_day_are_accepted() {
	let fixture = Fixture::new();
	// 65 records give breaks on lines 1 to 64.
	break_every_line_after_the_first(&fixture, 65);
	assert_eq!(acknowledge_until_walked(&fixture, 64), (64, Some(64)));
}

#[test]
fn a_sixty_fifth_break_in_one_day_is_returned_not_accepted() {
	let fixture = Fixture::new();
	// 66 records give breaks on lines 1 to 65.
	break_every_line_after_the_first(&fixture, 66);
	assert_eq!(acknowledge_until_walked(&fixture, 64), (64, None));
	assert!(
		accepted_lines(fixture.root(), Day(DAY + 3), None).is_err(),
		"the 65th break still stands"
	);
}
