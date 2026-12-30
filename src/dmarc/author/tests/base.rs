use super::*;

#[test]
fn reads_the_single_from_field() {
	assert_eq!(
		author(b"Subject: x\r\nFrom: \"Alice\" <alice@example.org>\r\n\r\nFrom: not@header.example\r\n"),
		Author::Addresses(vec!["alice@example.org".to_string()])
	);
	assert_eq!(
		author(b"from:\r\n <carol@example.org>\r\n\r\n"),
		Author::Addresses(vec!["carol@example.org".to_string()])
	);
}

#[test]
fn counts_every_spelling_of_the_from_name() {
	for raw in [
		&b"From: a@x.example\r\nFROM: b@x.example\r\n\r\n"[..],
		b"From: a@x.example\r\nFrom\t: b@x.example\r\n\r\n",
		b"From : a@x.example\r\nfrom: a@x.example\r\n\r\n",
	] {
		assert_eq!(author(raw), Author::MultipleFields);
	}
}

#[test]
fn reads_lf_only_header_blocks() {
	assert_eq!(
		author(b"Subject: x\nFrom: \"Alice\" <alice@example.org>\n\nbody\n"),
		Author::Addresses(vec!["alice@example.org".to_string()])
	);
	assert_eq!(
		author(b"From: a@x.example\nFrom: b@x.example\n\nbody\n"),
		Author::MultipleFields
	);
}

#[test]
fn a_field_without_an_address_is_missing() {
	assert_eq!(author(b"Subject: x\r\n\r\n"), Author::Missing);
	assert_eq!(author(b"From: undisclosed:;\r\n\r\n"), Author::Missing);
	assert_eq!(author(b"From: \xff@x.example\r\n\r\n"), Author::Missing);
}

#[test]
fn groups_and_lists_yield_every_address() {
	assert_eq!(
		author(b"From: team: a@x.example, b@y.example;\r\n\r\n"),
		Author::Addresses(vec!["a@x.example".to_string(), "b@y.example".to_string()])
	);
	assert_eq!(
		author_domain(b"From: team: a@x.example, b@y.example;\r\n\r\n"),
		AuthorDomain::Multiple(vec!["x.example".to_string(), "y.example".to_string()])
	);
}

#[test]
fn a_domain_that_cannot_be_a_dns_name_is_unreadable() {
	assert_eq!(author_domain(b"From: a@\r\n\r\n"), AuthorDomain::Unreadable);
	assert_eq!(
		author_domain(b"From: \"a@x\" <@>\r\n\r\n"),
		AuthorDomain::Unreadable
	);
	assert_eq!(
		author_domain(b"From: a@x..example\r\n\r\n"),
		AuthorDomain::Unreadable
	);
	assert_eq!(
		author_domain(b"From: a@.example\r\n\r\n"),
		AuthorDomain::Unreadable
	);
}

/// A literal alone in the message is Missing, as the published 0.19.0 read it:
/// the DMARC check answers a PermError and the message goes to the inbox.
#[test]
fn an_address_literal_alone_keeps_the_published_reading_missing() {
	assert_eq!(
		author_domain(b"From: a@[192.0.2.1]\r\n\r\n"),
		AuthorDomain::Missing
	);
}

/// A literal beside a real address is never milder than the real address
/// alone. 0.19.0 answered Missing for these (its first literal ended the read);
/// the real domain's policy applies here, as for several authors.
#[test]
fn a_literal_beside_a_real_address_is_never_milder() {
	let bank = AuthorDomain::Multiple(vec!["bank.example".to_string()]);
	assert_eq!(
		author_domain(b"From: ceo@bank.example, x@[192.0.2.1]\r\n\r\n"),
		bank
	);
	assert_eq!(
		author_domain(b"From: x@[192.0.2.1], ceo@bank.example\r\n\r\n"),
		bank
	);
}

/// Two From fields, one with the literal: 0.19.0 answered Multiple, and so
/// does this, over the real domain only, in either order.
#[test]
fn a_literal_in_a_second_from_field_is_never_milder() {
	let bank = AuthorDomain::Multiple(vec!["bank.example".to_string()]);
	assert_eq!(
		author_domain(b"From: ceo@bank.example\r\nFrom: x@[192.0.2.1]\r\n\r\n"),
		bank
	);
	assert_eq!(
		author_domain(b"From: x@[192.0.2.1]\r\nFrom: ceo@bank.example\r\n\r\n"),
		bank
	);
}

/// Literals only, several of them: 0.19.0 answered Missing; with no real
/// domain to apply, this is Unreadable.
#[test]
fn several_literals_without_a_real_domain_are_unreadable() {
	assert_eq!(
		author_domain(b"From: x@[192.0.2.1], y@[192.0.2.2]\r\n\r\n"),
		AuthorDomain::Unreadable
	);
}

/// A group holding one literal: 0.19.0 answered Missing, and so does this.
#[test]
fn a_group_holding_a_literal_keeps_the_published_reading_missing() {
	assert_eq!(
		author_domain(b"From: undisclosed: x@[192.0.2.1];\r\n\r\n"),
		AuthorDomain::Missing
	);
}

/// A display name that looks like an address does not make the literal a real
/// one: the address read is the literal, so 0.19.0's Missing stands.
#[test]
fn a_literal_with_a_lookalike_display_name_keeps_the_published_reading_missing() {
	assert_eq!(
		author_domain(b"From: \"ceo@bank.example\" <x@[192.0.2.1]>\r\n\r\n"),
		AuthorDomain::Missing
	);
}

#[test]
fn a_from_without_an_address_is_unreadable_not_missing() {
	assert_eq!(
		author_domain(b"Subject: x\r\nFrom: undisclosed:;\r\n\r\n"),
		AuthorDomain::Unreadable
	);
}

#[test]
fn an_address_holding_a_non_utf8_byte_is_unreadable() {
	assert_eq!(
		author_domain(b"From: ceo\xff@bank.example\r\n\r\n"),
		AuthorDomain::Unreadable
	);
	assert_eq!(
		author_domain(b"From: ceo@bank.example, eve\xff@sender.example\r\n\r\n"),
		AuthorDomain::Unreadable
	);
}

#[test]
fn a_non_utf8_display_name_keeps_the_address_readable() {
	assert_eq!(
		author_domain(b"From: \xff <ceo@bank.example>\r\n\r\n"),
		AuthorDomain::One("bank.example".to_string())
	);
}

#[test]
fn an_internationalised_domain_is_read_as_its_a_label() {
	assert_eq!(
		author_domain("From: ann@b\u{fc}cher.example\r\n\r\n".as_bytes()),
		AuthorDomain::One("xn--bcher-kva.example".to_string())
	);
}

#[test]
fn the_same_domain_in_two_fields_is_one_domain() {
	assert_eq!(
		author_domain(b"From: a@x.example\r\nFrom: b@X.example\r\n\r\n"),
		AuthorDomain::One("x.example".to_string())
	);
}

#[test]
fn more_than_ten_distinct_domains_keep_the_first_ten() {
	let ten: Vec<String> = (0..10).map(|i| format!("d{i}.example")).collect();
	let eleven: Vec<String> = (0..11).map(|i| format!("d{i}.example")).collect();
	let raw = |domains: &[String]| {
		let list: Vec<String> = domains.iter().map(|d| format!("u@{d}")).collect();
		format!("From: {}\r\n\r\n", list.join(", ")).into_bytes()
	};
	assert_eq!(
		author_domain(&raw(&ten)),
		AuthorDomain::Multiple(ten.clone())
	);
	assert_eq!(
		author_domain(&raw(&eleven)),
		AuthorDomain::TooManyDomains(ten)
	);
}

#[test]
fn a_from_naming_far_more_domains_than_the_cap_stops_at_the_cap() {
	let list: Vec<String> = (0..100_000).map(|i| format!("u@d{i}.example")).collect();
	let raw = format!("From: {}\r\n\r\n", list.join(", ")).into_bytes();
	let first = (0..10).map(|i| format!("d{i}.example")).collect();
	assert_eq!(author_domain(&raw), AuthorDomain::TooManyDomains(first));
}

/// A From field is data: a domain of one label is kept as the author domain,
/// because the message may have come from anywhere. The DMARC lookup that
/// follows finds no record for it and the message is not aligned with it.
#[test]
fn a_single_label_author_domain_is_kept_as_it_comes() {
	assert_eq!(
		author(b"From: user@localhost\r\n\r\n"),
		Author::Addresses(vec!["user@localhost".to_string()])
	);
	assert_eq!(
		author_domain(b"From: user@localhost\r\n\r\n"),
		AuthorDomain::One("localhost".to_string())
	);
	assert_eq!(
		author_domain(b"From: user@intranet\r\n\r\n"),
		AuthorDomain::One("intranet".to_string())
	);
}

#[test]
fn a_trailing_dot_is_not_part_of_the_author_domain() {
	assert_eq!(
		author_domain(b"From: CEO <ceo@Bank.Example.>\r\n\r\n"),
		AuthorDomain::One("bank.example".to_string())
	);
}

#[test]
fn a_non_utf8_byte_in_another_field_leaves_the_author_domain_readable() {
	assert_eq!(
		author_domain(b"From: ceo@bank.example\r\nX-Note: \xff\r\n\r\nbody\r\n"),
		AuthorDomain::One("bank.example".to_string())
	);
}
