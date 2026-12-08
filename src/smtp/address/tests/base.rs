//! Tests for the SMTP address parser.

use super::*;

#[test]
fn parses_internationalized_address() {
	// SMTPUTF8 (RFC 6531): UTF-8 in the local part and domain labels. The
	// stored domain is the lowercase ASCII A-label that the rest of the
	// server compares against, so `例え.example` lands on its `xn--` form
	// and `用户` stays exactly as the operator wrote it.
	let address = Address::parse("用户@例え.example").expect("valid utf-8 address");
	assert_eq!(address.local_part(), "用户");
	let (back, _) = idna::domain_to_unicode(address.domain());
	assert_eq!(back, "例え.example");
	// Control characters are still rejected.
	assert!(Address::parse("a\u{7f}b@example.org").is_err());
}

#[test]
fn parses_simple_address() {
	let address = Address::parse("alice@example.org").expect("valid");
	assert_eq!(address.local_part(), "alice");
	assert_eq!(address.domain(), "example.org");
	assert_eq!(address.to_string(), "alice@example.org");
}

#[test]
fn lowercases_the_local_part_and_the_domain() {
	let address = Address::parse("Alice.B@EXAMPLE.ORG").expect("valid");
	assert_eq!(address.local_part(), "alice.b");
	assert_eq!(address.domain(), "example.org");
	assert_eq!(address.to_string(), "alice.b@example.org");
}

#[test]
fn accepts_subaddressing_and_special_atoms() {
	assert!(Address::parse("user+tag@example.org").is_ok());
	assert!(Address::parse("user_name@example.org").is_ok());
	assert!(Address::parse("user=x{a}!b@example.org").is_ok());
}

#[test]
fn rejects_missing_at_sign() {
	assert_eq!(
		Address::parse("example.org"),
		Err(AddressError::MissingAtSign)
	);
}

#[test]
fn rejects_empty_or_dotted_local_part() {
	assert_eq!(
		Address::parse("@example.org"),
		Err(AddressError::InvalidLocalPart)
	);
	assert_eq!(
		Address::parse(".a@example.org"),
		Err(AddressError::InvalidLocalPart)
	);
	assert_eq!(
		Address::parse("a..b@example.org"),
		Err(AddressError::InvalidLocalPart)
	);
}

#[test]
fn rejects_quoted_local_part() {
	assert_eq!(
		Address::parse("\"a b\"@example.org"),
		Err(AddressError::InvalidLocalPart)
	);
}

#[test]
fn rejects_overlong_local_part() {
	let raw = format!("{}@example.org", "a".repeat(MAX_LOCAL_PART + 1));
	assert_eq!(Address::parse(&raw), Err(AddressError::InvalidLocalPart));
}

#[test]
fn rejects_overlong_address() {
	let raw = format!("a@{}.example.org", "b".repeat(MAX_ADDRESS));
	assert_eq!(Address::parse(&raw), Err(AddressError::TooLong));
}

#[test]
fn rejects_bad_domains() {
	assert_eq!(Address::parse("a@"), Err(AddressError::InvalidDomain));
	assert_eq!(Address::parse("a@nodot"), Err(AddressError::InvalidDomain));
	assert_eq!(
		Address::parse("a@-bad.example.org"),
		Err(AddressError::InvalidDomain)
	);
	assert_eq!(
		Address::parse("a@bad-.example.org"),
		Err(AddressError::InvalidDomain)
	);
	assert_eq!(
		Address::parse("a@exa_mple.org"),
		Err(AddressError::InvalidDomain)
	);
	assert_eq!(
		Address::parse("a@[127.0.0.1]"),
		Err(AddressError::InvalidDomain)
	);
}

#[test]
fn rejects_overlong_domain_label() {
	let raw = format!("a@{}.org", "b".repeat(64));
	assert_eq!(Address::parse(&raw), Err(AddressError::InvalidDomain));
}

#[test]
fn a_u_label_and_its_a_label_parse_to_one_domain_key() {
	// The U-label and the A-label of one internationalised domain land
	// on the same `domain()` after parsing, so the directory's domain
	// set can be a single set keyed on the canonical A-label.
	let u_label = Address::parse("alice@bücher.example").expect("valid u-label");
	let a_label = Address::parse("alice@xn--bcher-kva.example").expect("valid a-label");
	assert_eq!(u_label.domain(), a_label.domain());
}

#[test]
fn a_confusable_domain_is_refused_as_confusable() {
	// The rejection names its reason: this is `ConfusableDomain`, not the
	// generic `InvalidDomain`, so a downstream user-enumeration oracle
	// can stay silent about it the same way it stays silent about an
	// unknown user.
	let err = Address::parse("alice@раypal.com").unwrap_err();
	assert_eq!(err, AddressError::ConfusableDomain);
	assert_ne!(err, AddressError::InvalidDomain);
}

#[test]
fn rejects_a_domain_with_a_leading_space() {
	// The boundary refuses any ASCII whitespace inside the domain part
	// outright; a leading space used to slip through a `trim()` in the
	// normaliser and was silently accepted as `example.org`.
	assert_eq!(
		Address::parse("a@ example.org"),
		Err(AddressError::InvalidDomain)
	);
}

/// `local` octets of `a`, then `@forwarder.example` (18 octets).
fn at_forwarder(local: usize) -> String {
	format!("{}@forwarder.example", "a".repeat(local))
}

#[test]
fn a_long_local_part_is_refused_by_parse_and_accepted_by_parse_transport() {
	// 65 octets is just over the strict ceiling; 72 and 236 (whole address
	// 90 and 254 octets) show the transport bound is the whole-address cap.
	for local in [65, 72, 236] {
		let raw = at_forwarder(local);
		assert_eq!(
			Address::parse(&raw),
			Err(AddressError::InvalidLocalPart),
			"{local}"
		);
		let accepted = Address::parse_transport(&raw).expect("transport accepts it");
		assert_eq!(accepted.local_part().len(), local);
		assert_eq!(accepted.domain(), "forwarder.example");
	}
}

#[test]
fn the_whole_address_cap_holds_for_both_parsers() {
	// 237 + 18 = 255 octets.
	let raw = at_forwarder(237);
	assert_eq!(Address::parse(&raw), Err(AddressError::TooLong));
	assert_eq!(Address::parse_transport(&raw), Err(AddressError::TooLong));
}

#[test]
fn parse_transport_still_refuses_broken_addresses() {
	let broken = [
		"a..b@forwarder.example".to_string(),
		"\"a b\"@forwarder.example".to_string(),
		"a b@forwarder.example".to_string(),
		"a\r@forwarder.example".to_string(),
		"a\n@forwarder.example".to_string(),
		"a\0@forwarder.example".to_string(),
		"a\u{2028}@forwarder.example".to_string(),
		"a@b@forwarder.example".to_string(),
		"a@nodot".to_string(),
		"a@-bad.forwarder.example".to_string(),
		// A long local part does not excuse a broken one.
		format!("{}..b@forwarder.example", "a".repeat(72)),
	];
	for raw in &broken {
		assert!(Address::parse_transport(raw).is_err(), "{raw:?}");
	}
}

#[test]
fn a_reason_for_a_long_broken_local_part_names_the_broken_rule() {
	// 35 + 2 + 35 = 72 octets: the reason is the dots, not the 64 maximum.
	let raw = format!("{}..{}@forwarder.example", "a".repeat(35), "a".repeat(35));
	let why = crate::util::address_reason::parse_transport(&raw).expect_err("refused");
	assert!(why.contains("consecutive dots"), "{why}");
	assert!(!why.contains("maximum is 64"), "{why}");
	// The strict reason for the same value still says what the strict rule is.
	assert!(crate::util::address_reason::reason(&raw).contains("maximum is 64"));
}
