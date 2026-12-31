//! Tests for outbound transport selection and validation.

use super::*;

fn rule(account: Option<&str>, domain: Option<&str>, kind: TransportKind) -> Transport {
	Transport {
		account: account.map(str::to_string),
		domain: domain.map(str::to_string),
		kind,
		host: None,
		port: None,
		starttls: None,
		tls: None,
		username: None,
		password: None,
		socks_proxy: None,
		enabled: true,
	}
}

#[test]
fn account_beats_domain_beats_catch_all() {
	let rules = vec![
		rule(None, None, TransportKind::Fail), // catch-all
		rule(None, Some("example.com"), TransportKind::Relay), // domain
		rule(Some("alice"), None, TransportKind::Direct), // account
	];
	// Alice to example.com: the account rule wins.
	let chosen = select(&rules, Some("alice"), "example.com").expect("match");
	assert_eq!(chosen.kind, TransportKind::Direct);
	// Bob to example.com: the domain rule wins.
	let chosen = select(&rules, Some("bob"), "example.com").expect("match");
	assert_eq!(chosen.kind, TransportKind::Relay);
	// Bob to elsewhere: the catch-all.
	let chosen = select(&rules, Some("bob"), "other.test").expect("match");
	assert_eq!(chosen.kind, TransportKind::Fail);
}

#[test]
fn no_rules_selects_nothing() {
	assert!(select(&[], Some("alice"), "example.com").is_none());
}

#[test]
fn matching_is_case_insensitive() {
	let rules = vec![rule(None, Some("Example.COM"), TransportKind::Relay)];
	assert!(select(&rules, None, "example.com").is_some());
}

#[test]
fn relay_requires_host_and_port() {
	let mut r = rule(None, None, TransportKind::Relay);
	assert!(r.validate().is_err());
	r.host = Some("smarthost.test".into());
	r.port = Some(587);
	assert!(r.validate().is_ok());
}

#[test]
fn relay_auth_requires_starttls() {
	let mut r = rule(None, None, TransportKind::Relay);
	r.host = Some("smarthost.test".into());
	r.port = Some(587);
	r.username = Some("user".into());
	// AUTH without STARTTLS is rejected (no plaintext credentials).
	assert!(r.validate().is_err());
	r.starttls = Some(true);
	assert!(r.validate().is_ok());
}

#[test]
fn non_relay_kinds_skip_relay_validation() {
	assert!(rule(None, None, TransportKind::Direct).validate().is_ok());
	assert!(rule(None, None, TransportKind::Fail).validate().is_ok());
}

#[test]
fn a_rule_matches_by_account_or_by_domain_not_both() {
	let both = rule(Some("bob"), Some("partner.example"), TransportKind::Fail);
	let error = both.validate().expect_err("account and domain together");
	assert!(
		error.contains("account") && error.contains("domain"),
		"{error}"
	);
	assert!(
		rule(Some("bob"), None, TransportKind::Fail)
			.validate()
			.is_ok()
	);
	assert!(
		rule(None, Some("partner.example"), TransportKind::Fail)
			.validate()
			.is_ok()
	);
}

#[test]
fn a_direct_or_fail_rule_takes_no_relay_field() {
	type Setter = fn(&mut Transport);
	let fields: [(&str, Setter); 7] = [
		("host", |rule| rule.host = Some("smarthost.test".into())),
		("port", |rule| rule.port = Some(587)),
		("starttls", |rule| rule.starttls = Some(true)),
		("tls", |rule| rule.tls = Some(RelayTls::Implicit)),
		("username", |rule| rule.username = Some("u".into())),
		("password", |rule| rule.password = Some("p".into())),
		("socks_proxy", |rule| {
			rule.socks_proxy = Some("127.0.0.1:1080".into())
		}),
	];
	for kind in [TransportKind::Direct, TransportKind::Fail] {
		for (name, set) in fields {
			let mut with_field = rule(None, Some("partner.example"), kind);
			set(&mut with_field);
			let error = with_field
				.validate()
				.expect_err("a relay field on a non-relay rule");
			assert!(error.contains(name), "{name}: {error}");
		}
	}
	// The same fields are accepted on the relay they belong to.
	let mut relay = rule(None, Some("partner.example"), TransportKind::Relay);
	relay.host = Some("smarthost.test".into());
	relay.port = Some(587);
	relay.starttls = Some(true);
	relay.socks_proxy = Some("127.0.0.1:1080".into());
	assert!(relay.validate().is_ok());
}

#[test]
fn debug_redacts_the_relay_password() {
	let mut r = rule(None, None, TransportKind::Relay);
	r.host = Some("smarthost.test".into());
	r.port = Some(587);
	r.username = Some("relay-bot".into());
	r.password = Some("super-secret-relay-password".into());
	r.starttls = Some(true);
	let rendered = format!("{r:?}");
	assert!(
		!rendered.contains("super-secret-relay-password"),
		"Transport password leaked through Debug: {rendered}"
	);
	// The redaction marker is present so a debug impl that simply drops the
	// field rather than redacting it is also caught.
	assert!(
		rendered.contains("\"***\""),
		"Transport Debug has no `***` redaction marker: {rendered}"
	);
	// Non-secret fields keep printing verbatim so the log still identifies
	// which relay a rule belongs to.
	assert!(rendered.contains("relay-bot"));
	assert!(rendered.contains("smarthost.test"));
}
