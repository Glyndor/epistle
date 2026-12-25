//! Malformed lines, Apple groups, empty values and RFC 6350 folding.

use super::{isolated, measured};
use crate::webdav::caldav_filter::{MAX_QUERY_WORK, TooMuchWork};
use crate::webdav::carddav_filter::{self, AddressbookQueryFilter, MAX_CARD_PROPERTIES};

pub(super) fn hostile_card() -> String {
	format!(
		"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Hostile\r\nX-FOO\r\nX-EMPTY:\r\n\
		item1.EMAIL;TYPE=work:ali\r\n ce@example.org\r\nNOTE:start\r\n{}\
		EMAIL:other@example.net\r\nEND:VCARD\r\n",
		" x\r\n".repeat(500_000)
	)
}

pub(super) fn query(property: &str, text: &str) -> String {
	format!(
		"<CR:addressbook-query xmlns:D=\"DAV:\" xmlns:CR=\"urn:ietf:params:xml:ns:carddav\">\
		<D:prop><D:getetag/></D:prop><CR:filter><CR:prop-filter name=\"{property}\">\
		<CR:text-match match-type=\"equals\">{text}</CR:text-match>\
		</CR:prop-filter></CR:filter></CR:addressbook-query>"
	)
}

/// An `addressbook-query` whose filter takes `test` (`anyof` or `allof`) over
/// the given prop-filter elements.
fn query_with(test: &str, prop_filters: &str) -> String {
	format!(
		"<CR:addressbook-query xmlns:D=\"DAV:\" xmlns:CR=\"urn:ietf:params:xml:ns:carddav\">\
		<D:prop><D:getetag/></D:prop><CR:filter test=\"{test}\">{prop_filters}</CR:filter>\
		</CR:addressbook-query>"
	)
}

/// Whether the card matches, with the whole per-card bound available.
fn matches(filter: &AddressbookQueryFilter, card: &str) -> Result<bool, TooMuchWork> {
	let mut left = MAX_QUERY_WORK;
	carddav_filter::matches(filter, card, &mut left)
}

/// A card of exactly `total` property lines: `FN` and filler `X-P:v` lines.
fn card_with_properties(total: usize) -> String {
	format!(
		"BEGIN:VCARD\r\nFN:Ana\r\n{}END:VCARD\r\n",
		"X-P:v\r\n".repeat(total - 1)
	)
}

/// `count` negated `text-match` prop-filters on one property name.
fn negated_prop_filters(count: usize, name: &str, text: &str) -> String {
	format!(
		"<CR:prop-filter name=\"{name}\"><CR:text-match negate-condition=\"yes\">{text}</CR:text-match></CR:prop-filter>"
	)
	.repeat(count)
}

#[test]
fn hostile_properties_match_exactly_with_bounded_memory() {
	isolated(
		"card::hostile_properties_match_exactly_with_bounded_memory",
		|| {
			let card = hostile_card();
			assert!(card.len() as u64 <= crate::webdav::report_bounds::MAX_RESOURCE_BYTES);
			for (property, value, expected) in [
				("EMAIL", "alice@example.org", true),
				("EMAIL", "other@example.net", true),
				("EMAIL", "ce@example.org", false),
				("X-EMPTY", "", true),
				("X-FOO", "", false),
				("FN", "Hostile", true),
			] {
				let f = carddav_filter::parse(&query(property, value)).expect("filter");
				assert_eq!(
					measured(|| matches(&f, &card).expect("within the work bound")),
					expected,
					"{property}={value}"
				);
			}
		},
	);
}

#[test]
fn card_at_the_property_bound_is_judged_and_one_past_it_is_not() {
	isolated(
		"card::card_at_the_property_bound_is_judged_and_one_past_it_is_not",
		|| {
			let f = carddav_filter::parse(&query("FN", "Ana")).expect("filter");
			let at_bound = card_with_properties(MAX_CARD_PROPERTIES);
			assert_eq!(measured(|| matches(&f, &at_bound)), Ok(true));
			let past = card_with_properties(MAX_CARD_PROPERTIES + 1);
			assert_eq!(measured(|| matches(&f, &past)), Err(TooMuchWork::Object));
		},
	);
}

#[test]
fn many_properties_against_many_prop_filters_are_refused() {
	isolated(
		"card::many_properties_against_many_prop_filters_are_refused",
		|| {
			let card = card_with_properties(200_000);
			let f =
				carddav_filter::parse(&query_with("allof", &negated_prop_filters(600, "X-P", "z")))
					.expect("filter");
			assert_eq!(measured(|| matches(&f, &card)), Err(TooMuchWork::Object));
		},
	);
}

#[test]
fn one_two_mebibyte_value_against_many_prop_filters_is_refused() {
	isolated(
		"card::one_two_mebibyte_value_against_many_prop_filters_is_refused",
		|| {
			let value = "x".repeat(2 * 1024 * 1024);
			let card = format!("BEGIN:VCARD\r\nFN:Ana\r\nNOTE:{value}\r\nEND:VCARD\r\n");
			let f = carddav_filter::parse(&query_with(
				"allof",
				&negated_prop_filters(600, "NOTE", "z"),
			))
			.expect("filter");
			assert_eq!(measured(|| matches(&f, &card)), Err(TooMuchWork::Budget));
		},
	);
}

#[test]
fn ordinary_card_with_five_prop_filters_answers_as_before() {
	isolated(
		"card::ordinary_card_with_five_prop_filters_answers_as_before",
		|| {
			let mut card =
				String::from("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ana Team\r\nORG:Room 4\r\n");
			for i in 0..27 {
				card.push_str(&format!("X-N{i}:v\r\n"));
			}
			card.push_str("END:VCARD\r\n");
			let hits = "<CR:prop-filter name=\"FN\"><CR:text-match>ana</CR:text-match></CR:prop-filter>\
				<CR:prop-filter name=\"ORG\"><CR:text-match match-type=\"equals\">room 4</CR:text-match></CR:prop-filter>\
				<CR:prop-filter name=\"X-MISSING\"><CR:is-not-defined/></CR:prop-filter>\
				<CR:prop-filter name=\"FN\"><CR:text-match match-type=\"starts-with\">ana</CR:text-match></CR:prop-filter>\
				<CR:prop-filter name=\"X-N26\"/>";
			let f = carddav_filter::parse(&query_with("allof", hits)).expect("filter");
			assert_eq!(measured(|| matches(&f, &card)), Ok(true));
			let miss = format!(
				"{hits}<CR:prop-filter name=\"ORG\"><CR:text-match match-type=\"ends-with\">9</CR:text-match></CR:prop-filter>"
			);
			let f = carddav_filter::parse(&query_with("allof", &miss)).expect("filter");
			assert_eq!(measured(|| matches(&f, &card)), Ok(false));
		},
	);
}

#[test]
fn a_long_needle_is_compared_in_full() {
	isolated("card::a_long_needle_is_compared_in_full", || {
		let needle = "n".repeat(100_000);
		let card = format!("BEGIN:VCARD\r\nFN:Ana\r\nNOTE:{needle}\r\nEND:VCARD\r\n");
		let same = carddav_filter::parse(&query_with(
			"anyof",
			&format!(
				"<CR:prop-filter name=\"NOTE\"><CR:text-match match-type=\"equals\">{needle}</CR:text-match></CR:prop-filter>"
			),
		))
		.expect("filter");
		assert_eq!(measured(|| matches(&same, &card)), Ok(true));
		let longer = carddav_filter::parse(&query_with(
			"anyof",
			&format!(
				"<CR:prop-filter name=\"NOTE\"><CR:text-match match-type=\"equals\">{needle}x</CR:text-match></CR:prop-filter>"
			),
		))
		.expect("filter");
		assert_eq!(measured(|| matches(&longer, &card)), Ok(false));
	});
}

#[test]
fn a_one_mebibyte_photo_does_not_stop_a_filter_on_fn() {
	isolated(
		"card::a_one_mebibyte_photo_does_not_stop_a_filter_on_fn",
		|| {
			let photo = "A".repeat(1024 * 1024);
			let card = format!(
				"BEGIN:VCARD\r\nFN:Ana\r\nPHOTO;ENCODING=b;TYPE=JPEG:{photo}\r\nEND:VCARD\r\n"
			);
			let f = carddav_filter::parse(&query("FN", "Ana")).expect("filter");
			assert_eq!(measured(|| matches(&f, &card)), Ok(true));
		},
	);
}
