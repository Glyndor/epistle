//! The macro expansion of RFC 7208 section 7, with the examples of its
//! section 7.4, and the limit of section 4.8 on the length of an expanded
//! domain-spec.

use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The sender of the RFC 7208 section 7.4 examples.
const SENDER: &str = "strong-bad@email.example.com";

fn expand(spec: &str, from: IpAddr, domain: &str) -> Result<String, SpfOutcome> {
	expand_macro(spec, from, domain, SENDER, "mx.example.com")
}

/// The section 7.4 examples: sender 192.0.2.3, current domain example.com.
fn rfc(spec: &str) -> Result<String, SpfOutcome> {
	expand(spec, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), "example.com")
}

#[test]
fn rfc_7208_sender_macros() {
	assert_eq!(rfc("%{s}"), Ok("strong-bad@email.example.com".to_string()));
	assert_eq!(rfc("%{o}"), Ok("email.example.com".to_string()));
}

#[test]
fn rfc_7208_local_part_macros() {
	assert_eq!(rfc("%{l}"), Ok("strong-bad".to_string()));
	assert_eq!(rfc("%{l-}"), Ok("strong.bad".to_string()));
	assert_eq!(rfc("%{lr}"), Ok("strong-bad".to_string()));
	assert_eq!(rfc("%{lr-}"), Ok("bad.strong".to_string()));
	assert_eq!(rfc("%{l1r-}"), Ok("strong".to_string()));
}

#[test]
fn rfc_7208_domain_macros_keep_the_rightmost_labels() {
	assert_eq!(rfc("%{d}"), Ok("example.com".to_string()));
	assert_eq!(rfc("%{d4}"), Ok("example.com".to_string()));
	assert_eq!(rfc("%{d2}"), Ok("example.com".to_string()));
	assert_eq!(rfc("%{d1}"), Ok("com".to_string()));
	assert_eq!(rfc("%{dr}"), Ok("com.example".to_string()));
}

#[test]
fn rfc_7208_reversed_ipv4_in_a_domain_spec() {
	assert_eq!(
		rfc("%{ir}.%{v}._spf.%{d2}"),
		Ok("3.2.0.192.in-addr._spf.example.com".to_string())
	);
}

#[test]
fn rfc_7208_reversed_ipv6_in_a_domain_spec() {
	let from = IpAddr::V6("2001:db8::cb01".parse::<Ipv6Addr>().expect("ipv6"));
	let nibbles = format!("1.0.b.c{}.8.b.d.0.1.0.0.2", ".0".repeat(20));
	assert_eq!(
		expand("%{ir}.%{v}._spf.%{d2}", from, "example.com"),
		Ok(format!("{nibbles}.ip6._spf.example.com"))
	);
}

#[test]
fn an_upper_case_macro_letter_expands_like_its_lower_case_when_nothing_needs_escaping() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	assert_eq!(
		expand("%{I}.%{D}", from, "example.com"),
		Ok("192.0.2.3.example.com".to_string())
	);
}

#[test]
fn an_expansion_of_253_octets_is_kept_whole() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	let domain = format!(
		"{}.{}.{}.{}",
		"a".repeat(63),
		"a".repeat(63),
		"a".repeat(63),
		"b".repeat(61)
	);
	assert_eq!(domain.len(), 253);
	assert_eq!(expand("%{d}", from, &domain), Ok(domain.clone()));
}

#[test]
fn an_expansion_of_254_octets_drops_exactly_one_label() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	let (a, b) = ("a".repeat(63), "b".repeat(62));
	let domain = format!("{a}.{a}.{a}.{b}");
	assert_eq!(domain.len(), 254);
	assert_eq!(expand("%{d}", from, &domain), Ok(format!("{a}.{a}.{b}")));
}

#[test]
fn an_expansion_longer_than_253_octets_drops_labels_from_the_left() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	let label = "a".repeat(63);
	let domain = format!("{label}.{label}.{label}.{label}");
	assert_eq!(domain.len(), 255);
	assert_eq!(
		expand("%{d}", from, &domain),
		Ok(format!("{label}.{label}.{label}"))
	);
}

/// An upper case macro letter URL-escapes what it expands to, and a lower case
/// one leaves it as it is (RFC 7208 section 7.3). The sender has a `+` and an
/// `@`, which both need escaping.
#[test]
fn an_upper_case_macro_letter_url_escapes_its_expansion() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	let expand_as = |spec: &str| {
		expand_macro(
			spec,
			from,
			"example.com",
			"a+b@example.org",
			"mx.example.com",
		)
	};
	assert_eq!(expand_as("%{s}"), Ok("a+b@example.org".to_string()));
	assert_eq!(expand_as("%{S}"), Ok("a%2Bb%40example.org".to_string()));
	assert_eq!(expand_as("%{l}"), Ok("a+b".to_string()));
	assert_eq!(expand_as("%{L}"), Ok("a%2Bb".to_string()));
	assert_eq!(expand_as("%{o}"), Ok("example.org".to_string()));
	assert_eq!(expand_as("%{O}"), Ok("example.org".to_string()));
	assert_eq!(expand_as("%{d}"), Ok("example.com".to_string()));
	assert_eq!(expand_as("%{D}"), Ok("example.com".to_string()));
	assert_eq!(expand_as("%{h}"), Ok("mx.example.com".to_string()));
	assert_eq!(expand_as("%{H}"), Ok("mx.example.com".to_string()));
	assert_eq!(expand_as("%{i}"), Ok("192.0.2.3".to_string()));
	assert_eq!(expand_as("%{I}"), Ok("192.0.2.3".to_string()));
	assert_eq!(expand_as("%{v}"), Ok("in-addr".to_string()));
	assert_eq!(expand_as("%{V}"), Ok("in-addr".to_string()));
}

/// `%{p}` is `unknown`, since no name is validated for the client, in either
/// case and with a suffix.
#[test]
fn the_p_macro_expands_to_unknown_in_either_case() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	assert_eq!(
		expand("%{p}.example.com", from, "example.com"),
		Ok("unknown.example.com".to_string())
	);
	assert_eq!(
		expand("%{P}", from, "example.com"),
		Ok("unknown".to_string())
	);
}

/// A domain name that comes out of the expansion is lowercase, whether it
/// has macros in it or not.
#[test]
fn a_domain_spec_comes_back_in_lowercase() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	assert_eq!(
		expand("Mail.Example.ORG", from, "example.com"),
		Ok("mail.example.org".to_string())
	);
	assert_eq!(
		expand("%{D}.Example.ORG", from, "example.com"),
		Ok("example.com.example.org".to_string())
	);
}

/// The `%{S}` expansion escapes every octet of the sender that is not
/// unreserved, UTF-8 octet by octet, and the `@`.
#[test]
fn an_upper_case_sender_escapes_each_utf8_octet() {
	let from = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
	let expanded = expand_macro(
		"%{S}",
		from,
		"example.com",
		"josé@example.org",
		"mx.example.com",
	);
	assert_eq!(expanded, Ok("jos%C3%A9%40example.org".to_string()));
}
