use std::net::IpAddr;

use super::*;
use crate::config::is_operator_network;

fn llm(endpoint: &str, allow_private_endpoint: bool) -> Llm {
	Llm {
		endpoint: endpoint.to_string(),
		api_key_env: "EPISTLE_LLM_API_KEY".to_string(),
		model: "gpt-4o-mini".to_string(),
		uncertain_low: 0.35,
		uncertain_high: 0.65,
		timeout_secs: 10,
		max_body_bytes: 16384,
		allow_private_endpoint,
	}
}

#[test]
fn https_loads_without_a_notice() {
	for endpoint in [
		"https://api.example/v1/chat/completions",
		"https://10.0.0.5/v1/chat/completions",
	] {
		let llm = llm(endpoint, false);
		assert!(llm.validate().is_ok(), "{endpoint}");
		assert!(llm.endpoint_notice().is_none(), "{endpoint}");
	}
}

#[test]
fn http_to_loopback_loads_without_a_notice() {
	for endpoint in [
		"http://127.0.0.1:8080/v1/chat/completions",
		"http://localhost:8080/v1/chat/completions",
		"http://[::1]:8080/v1/chat/completions",
	] {
		let llm = llm(endpoint, false);
		assert!(llm.validate().is_ok(), "{endpoint}");
		assert!(llm.endpoint_notice().is_none(), "{endpoint}");
	}
}

#[test]
fn http_to_a_private_address_needs_the_option() {
	let endpoint = "http://10.0.0.5:8080/v1/chat/completions";
	let allowed = llm(endpoint, true);
	assert!(allowed.validate().is_ok());
	assert!(allowed.endpoint_notice().is_none());
	// Without the option it still loads in this release, with a notice that
	// names the setting; the key and the text are not sent to it.
	let refused = llm(endpoint, false);
	assert!(refused.validate().is_ok());
	let notice = refused.endpoint_notice().expect("a notice");
	assert!(notice.contains("allow_private_endpoint"), "{notice}");
	assert!(notice.contains("10.0.0.5"), "{notice}");
}

#[test]
fn http_to_a_public_address_loads_with_a_notice_and_is_never_allowed() {
	for (endpoint, allow) in [
		("http://8.8.8.8/v1/chat/completions", false),
		("http://8.8.8.8/v1/chat/completions", true),
		("http://llm.example.net/v1/chat/completions", false),
	] {
		let llm = llm(endpoint, allow);
		assert!(llm.validate().is_ok(), "{endpoint} {allow}");
		let notice = llm.endpoint_notice().expect("a notice");
		assert!(!notice.contains("sk-"), "{notice}");
	}
	let notice = llm("http://llm.example.net/v1/chat/completions", false)
		.endpoint_notice()
		.expect("a notice");
	assert!(notice.contains("llm.example.net"), "{notice}");
}

#[test]
fn garbage_and_other_schemes_are_refused_at_load() {
	for endpoint in [
		"not a url",
		"ftp://llm.example.net/v1",
		"file:///etc/llm",
		"http://",
	] {
		let error = llm(endpoint, true)
			.validate()
			.expect_err("an endpoint that is not https or http must fail");
		let text = format!("{error}");
		assert!(text.contains("[antispam_llm] "), "{text}");
		assert!(text.contains("endpoint"), "{text}");
	}
}

#[test]
fn loopback_is_accepted_in_ipv6_and_in_capitals() {
	assert_eq!(
		classify_endpoint("http://[::1]:8080/x", false),
		Ok(EndpointClass::Loopback)
	);
	assert_eq!(
		classify_endpoint("http://LOCALHOST:8080/x", false),
		Ok(EndpointClass::Loopback)
	);
}

#[test]
fn private_ipv6_is_refused_unless_the_option_allows_it() {
	assert_eq!(
		classify_endpoint("http://[fd00::1]:8080/x", false),
		Ok(EndpointClass::PlainRefused)
	);
	assert_eq!(
		classify_endpoint("http://[fd00::1]:8080/x", true),
		Ok(EndpointClass::Plain)
	);
}

#[test]
fn link_local_metadata_address_is_refused_without_the_option() {
	assert_eq!(
		classify_endpoint("http://169.254.169.254/", false),
		Ok(EndpointClass::PlainRefused)
	);
	assert_eq!(
		classify_endpoint("http://169.254.169.254/", true),
		Ok(EndpointClass::PlainRefused)
	);
}

/// Each range with its first and last address and the neighbours just outside
/// it, and whether the content may go unencrypted to it (the operator's own
/// network). Loopback is handled before the operator check.
const OPERATOR_TABLE: &[(&str, bool)] = &[
	("127.0.0.0", true),
	("127.255.255.255", true),
	("126.255.255.255", false),
	("128.0.0.0", false),
	("10.0.0.0", true),
	("10.255.255.255", true),
	("9.255.255.255", false),
	("11.0.0.0", false),
	("172.16.0.0", true),
	("172.31.255.255", true),
	("172.15.255.255", false),
	("172.32.0.0", false),
	("192.168.0.0", true),
	("192.168.255.255", true),
	("192.167.255.255", false),
	("192.169.0.0", false),
	("100.64.0.0", true),
	("100.127.255.255", true),
	("100.63.255.255", false),
	("100.128.0.0", false),
	("169.254.0.0", false),
	("169.254.169.254", false),
	("169.254.255.255", false),
	("0.0.0.0", false),
	("0.255.255.255", false),
	("1.0.0.0", false),
	("255.255.255.255", false),
	("224.0.0.0", false),
	("239.255.255.255", false),
	("192.0.2.1", false),
	("198.51.100.1", false),
	("203.0.113.1", false),
	("8.8.8.8", false),
	("::1", true),
	("::2", false),
	("fc00::", true),
	("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
	("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
	("fe00::", false),
	("fe80::", false),
	("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
	("ff02::1", false),
	("2001:db8::1", false),
	("::", false),
	("::ffff:169.254.169.254", false),
	("::ffff:10.0.0.5", true),
	("::10.0.0.5", true),
	("::169.254.169.254", false),
	("64:ff9b::a9fe:a9fe", false),
	("64:ff9b::a00:5", true),
	("2002:a9fe:a9fe::1", false),
	("2002:a00:5::1", true),
	("2001::1", false),
];

#[test]
fn the_operator_network_is_exactly_the_listed_ranges() {
	for (text, operator) in OPERATOR_TABLE {
		let ip: IpAddr = text.parse().expect(text);
		assert_eq!(is_operator_network(ip), *operator, "{text}");
		let url = match ip {
			IpAddr::V4(_) => format!("http://{text}/x"),
			IpAddr::V6(_) => format!("http://[{text}]/x"),
		};
		let (without, with) = if ip.is_loopback() {
			(EndpointClass::Loopback, EndpointClass::Loopback)
		} else if *operator {
			(EndpointClass::PlainRefused, EndpointClass::Plain)
		} else {
			(EndpointClass::PlainRefused, EndpointClass::PlainRefused)
		};
		assert_eq!(
			classify_endpoint(&url, false),
			Ok(without),
			"{url} without the option"
		);
		assert_eq!(
			classify_endpoint(&url, true),
			Ok(with),
			"{url} with the option"
		);
	}
}

#[test]
fn https_is_accepted_whatever_the_address() {
	assert_eq!(
		classify_endpoint("https://169.254.169.254/", false),
		Ok(EndpointClass::Tls)
	);
	assert_eq!(
		classify_endpoint("https://10.0.0.5/", false),
		Ok(EndpointClass::Tls)
	);
}

#[test]
fn an_ipv4_loopback_written_as_ipv6_is_loopback_with_or_without_the_option() {
	for allow in [false, true] {
		assert_eq!(
			classify_endpoint("http://[::ffff:127.0.0.1]:8080/v1", allow),
			Ok(EndpointClass::Loopback),
			"allow_private = {allow}"
		);
	}
}

#[test]
fn a_6to4_address_carrying_link_local_is_refused_even_with_the_option() {
	assert_eq!(
		classify_endpoint("http://[2002:a9fe:a9fe::1]/x", true),
		Ok(EndpointClass::PlainRefused)
	);
}

#[test]
fn a_name_is_judged_at_connect_time_so_it_loads_with_the_option() {
	assert_eq!(
		classify_endpoint("http://llm.example.net/v1/chat/completions", true),
		Ok(EndpointClass::Plain)
	);
}

#[test]
fn a_6to4_address_carrying_the_metadata_address_is_refused_even_with_the_option() {
	assert_eq!(
		classify_endpoint("http://[2002:a9fe:a9fe::1]/x", true),
		Ok(EndpointClass::PlainRefused)
	);
}
