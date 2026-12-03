//! The lists of one account or alias.

use super::*;

fn strings(entries: &[&str]) -> Vec<String> {
	entries.iter().map(|entry| entry.to_string()).collect()
}

#[test]
fn no_rules_allow_everybody() {
	let rules = AddressRules::default();
	assert!(rules.is_empty());
	let compiled = rules.compile();
	assert!(compiled.is_empty());
	assert!(!compiled.refuses_sender("anyone@example.net"));
	assert!(!compiled.refuses_sender(""));
	assert!(!compiled.needs_verified_sender());
	assert!(!compiled.refuses_recipient("anyone@example.net"));
}

#[test]
fn entries_are_stored_in_their_canonical_form_once() {
	let mut rules = AddressRules::default();
	let added = rules
		.add(
			RuleList::AllowFrom,
			&strings(&[
				"Partner@Example.NET",
				"Example.COM",
				"*.Example.Org",
				"example.com",
			]),
		)
		.expect("entries are valid");
	assert_eq!(added, 3);
	assert_eq!(
		rules.allow_from,
		strings(&["partner@example.net", "example.com", "*.example.org"])
	);
	let again = rules
		.add(RuleList::AllowFrom, &strings(&["EXAMPLE.com"]))
		.expect("entries are valid");
	assert_eq!(again, 0);
}

#[test]
fn an_entry_written_by_hand_in_another_spelling_is_the_same_entry() {
	let mut rules = AddressRules {
		allow_from: strings(&["Partner@Example.NET", "partner@example.net", "not an entry"]),
		..AddressRules::default()
	};
	let added = rules
		.add(RuleList::AllowFrom, &strings(&["partner@example.net"]))
		.expect("entries are valid");
	assert_eq!(added, 0, "the list had it in capitals");
	assert_eq!(
		rules.allow_from,
		strings(&["partner@example.net", "not an entry"]),
		"the list is kept in its canonical form and an entry that does not parse stays"
	);
	rules.allow_from = strings(&["Partner@Example.NET", "example.org"]);
	let removed = rules
		.remove(RuleList::AllowFrom, &strings(&["partner@example.net"]))
		.expect("entries are valid");
	assert_eq!(
		removed, 1,
		"the entry is taken off in whichever spelling it is"
	);
	assert_eq!(rules.allow_from, strings(&["example.org"]));
}

#[test]
fn an_entry_that_is_not_an_address_or_a_domain_changes_nothing() {
	let mut rules = AddressRules::default();
	rules
		.add(RuleList::DenyFrom, &strings(&["a@example.net"]))
		.expect("valid");
	for bad in ["not an address", "a*@example.net", "localhost", ""] {
		let result = rules.add(RuleList::DenyFrom, &strings(&["b@example.net", bad]));
		assert!(result.is_err(), "{bad:?} is refused");
		assert_eq!(rules.deny_from, strings(&["a@example.net"]), "{bad:?}");
	}
}

#[test]
fn a_list_holds_at_most_the_entries_a_scope_list_does() {
	let mut rules = AddressRules::default();
	let many: Vec<String> = (0..=MAX_ENTRIES)
		.map(|n| format!("a{n}@example.net"))
		.collect();
	assert!(rules.add(RuleList::AllowTo, &many).is_err());
	assert!(rules.allow_to.is_empty());
	assert!(rules.add(RuleList::AllowTo, &many[..MAX_ENTRIES]).is_ok());
}

#[test]
fn remove_and_clear_take_entries_off() {
	let mut rules = AddressRules::default();
	rules
		.add(
			RuleList::DenyTo,
			&strings(&["a@example.net", "example.org"]),
		)
		.expect("valid");
	rules
		.add(RuleList::AllowFrom, &strings(&["example.com"]))
		.expect("valid");
	assert_eq!(
		rules
			.remove(
				RuleList::DenyTo,
				&strings(&["A@example.net", "other.example"])
			)
			.expect("valid"),
		1
	);
	assert_eq!(rules.deny_to, strings(&["example.org"]));
	assert_eq!(rules.clear(RuleList::DenyTo), 1);
	assert_eq!(rules.allow_from, strings(&["example.com"]));
	assert_eq!(rules.clear_all(), 1);
	assert!(rules.is_empty());
}

#[test]
fn a_sender_must_be_on_a_non_empty_allow_list_and_off_the_deny_list() {
	let mut rules = AddressRules::default();
	rules
		.add(
			RuleList::AllowFrom,
			&strings(&["partner.example", "ceo@example.net"]),
		)
		.expect("valid");
	rules
		.add(RuleList::DenyFrom, &strings(&["bad@partner.example"]))
		.expect("valid");
	let compiled = rules.compile();
	assert!(compiled.needs_verified_sender());
	assert!(!compiled.refuses_sender("anyone@partner.example"));
	assert!(!compiled.refuses_sender("CEO@example.net"));
	assert!(compiled.refuses_sender("bad@partner.example"));
	assert!(compiled.refuses_sender("anyone@elsewhere.example"));
	assert!(compiled.refuses_sender("anyone@mail.partner.example"));
}

#[test]
fn the_null_sender_matches_no_entry() {
	let mut rules = AddressRules::default();
	rules
		.add(RuleList::DenyFrom, &strings(&["example.net"]))
		.expect("valid");
	assert!(
		!rules.compile().refuses_sender(""),
		"a deny list never refuses bounces"
	);
	rules
		.add(RuleList::AllowFrom, &strings(&["example.net"]))
		.expect("valid");
	assert!(
		rules.compile().refuses_sender(""),
		"an allow list does not name them"
	);
}

#[test]
fn recipients_follow_the_same_rule() {
	let mut rules = AddressRules::default();
	rules
		.add(
			RuleList::AllowTo,
			&strings(&["example.org", "*.example.net"]),
		)
		.expect("valid");
	rules
		.add(RuleList::DenyTo, &strings(&["secret@example.org"]))
		.expect("valid");
	let compiled = rules.compile();
	assert!(!compiled.refuses_recipient("a@example.org"));
	assert!(!compiled.refuses_recipient("a@deep.example.net"));
	assert!(compiled.refuses_recipient("a@example.net"));
	assert!(compiled.refuses_recipient("secret@example.org"));
	assert!(compiled.refuses_recipient("a@elsewhere.example"));
	assert!(!compiled.needs_verified_sender());
}

#[test]
fn a_list_whose_entries_do_not_parse_refuses_instead_of_allowing() {
	// A hand-edited file: the list has entries, none of them usable.
	let rules = AddressRules {
		allow_from: strings(&["not an address"]),
		allow_to: strings(&["also bad"]),
		..AddressRules::default()
	};
	assert!(rules.validate().is_err());
	let compiled = rules.compile();
	assert!(compiled.refuses_sender("anyone@example.net"));
	assert!(compiled.needs_verified_sender());
	assert!(compiled.refuses_recipient("anyone@example.net"));
}

#[test]
fn a_deny_list_whose_entries_do_not_parse_refuses_everybody() {
	let rules = AddressRules {
		deny_from: strings(&["not an address"]),
		..AddressRules::default()
	};
	let compiled = rules.compile();
	assert!(compiled.refuses_sender("anyone@example.net"));
	assert!(!compiled.is_empty());
	let rules = AddressRules {
		deny_to: strings(&["not an address"]),
		..AddressRules::default()
	};
	let compiled = rules.compile();
	assert!(compiled.refuses_recipient("anyone@example.net"));
	assert!(!compiled.is_empty());
}

#[test]
fn a_deny_list_that_parses_refuses_only_what_it_names() {
	let rules = AddressRules {
		deny_from: strings(&["spam@example.net"]),
		deny_to: strings(&["blocked@example.net"]),
		..AddressRules::default()
	};
	let compiled = rules.compile();
	assert!(compiled.refuses_sender("spam@example.net"));
	assert!(!compiled.refuses_sender("otro@example.net"));
	assert!(compiled.refuses_recipient("blocked@example.net"));
	assert!(!compiled.refuses_recipient("otro@example.net"));
}

#[test]
fn empty_lists_are_not_written_and_a_file_without_them_reads_back() {
	let mut rules = AddressRules::default();
	assert_eq!(toml::to_string(&rules).expect("serializes"), "");
	rules
		.add(RuleList::DenyTo, &strings(&["example.org"]))
		.expect("valid");
	let text = toml::to_string(&rules).expect("serializes");
	assert_eq!(text, "deny_to = [\"example.org\"]\n");
	assert_eq!(toml::from_str::<AddressRules>(&text).expect("reads"), rules);
	assert_eq!(
		toml::from_str::<AddressRules>("").expect("reads"),
		AddressRules::default()
	);
}

#[test]
fn the_names_of_the_lists_round_trip() {
	for list in RuleList::ALL {
		assert_eq!(RuleList::parse(list.flag()), Some(list));
		assert_eq!(list.key().replace('_', "-"), list.flag());
	}
	assert_eq!(RuleList::parse("ALLOW-FROM"), Some(RuleList::AllowFrom));
	assert_eq!(RuleList::parse("allow_from"), None);
}

#[test]
fn a_key_that_is_not_a_list_is_refused() {
	let error = toml::from_str::<AddressRules>("allow_form = [\"a.example\"]")
		.expect_err("a key that is not a list is refused");
	assert!(error.to_string().contains("allow_form"), "{error}");
}

#[test]
fn the_four_lists_still_read() {
	let rules: AddressRules = toml::from_str(
		"allow_from = [\"a.example\"]\nallow_to = [\"b.example\"]\n\
		 deny_from = [\"c.example\"]\ndeny_to = [\"d.example\"]\n",
	)
	.expect("reads");
	assert_eq!(rules.allow_from, ["a.example"]);
	assert_eq!(rules.allow_to, ["b.example"]);
	assert_eq!(rules.deny_from, ["c.example"]);
	assert_eq!(rules.deny_to, ["d.example"]);
}
