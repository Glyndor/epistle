use super::{AddressbookQueryFilter, MAX_CARD_PROPERTIES, PropFilter, Test, matches, parse};
use crate::webdav::caldav_filter::{MAX_QUERY_WORK, TooMuchWork};

/// An `addressbook-query` body whose `filter` holds `inner`.
fn body_with(inner: &str) -> String {
	format!(
		"<CR:addressbook-query xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><CR:filter>{inner}</CR:filter></CR:addressbook-query>"
	)
}

#[test]
fn a_prop_filter_scan_is_charged_for_every_property_it_reads() {
	// A card of the most properties it may hold, and a thousand prop-filters
	// that each read all of them: the search cannot finish within its bound.
	let mut vcf = String::from("BEGIN:VCARD\r\n");
	for _ in 0..MAX_CARD_PROPERTIES {
		vcf.push_str("X-P:v\r\n");
	}
	vcf.push_str("END:VCARD\r\n");
	let filter = AddressbookQueryFilter {
		test: Test::AllOf,
		prop_filters: (0..1000)
			.map(|_| PropFilter {
				name: "X-NONE".to_string(),
				test: Test::AnyOf,
				is_not_defined: true,
				text_matches: Vec::new(),
			})
			.collect(),
	};
	let mut left = MAX_QUERY_WORK;
	assert_eq!(matches(&filter, &vcf, &mut left), Err(TooMuchWork::Budget));
}

#[test]
fn a_filter_names_at_most_64_prop_filters_and_64_text_matches() {
	let prop = |n: usize| "<CR:prop-filter name=\"FN\"/>".repeat(n);
	assert!(parse(&body_with(&prop(64))).is_ok());
	assert!(parse(&body_with(&prop(65))).is_err());
	let text = |n: usize| {
		format!(
			"<CR:prop-filter name=\"FN\">{}</CR:prop-filter>",
			"<CR:text-match>a</CR:text-match>".repeat(n)
		)
	};
	assert!(parse(&body_with(&text(64))).is_ok());
	assert!(parse(&body_with(&text(65))).is_err());
	let split = format!("{}{}", text(33), text(33));
	assert!(parse(&body_with(&split)).is_err());
}
