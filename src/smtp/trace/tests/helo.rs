//! The HELO names a trace field may carry: host names and bracketed address
//! literals, nothing that could end a field or start a result.

use super::*;

#[test]
fn host_names_and_address_literals_are_accepted() {
	let longest = "a".repeat(255);
	for name in [
		"mx.example.org",
		"a-b_c",
		"x",
		"[192.0.2.7]",
		"[IPv6:2001:db8::1]",
		longest.as_str(),
	] {
		assert!(is_helo_identity(name), "{name}");
	}
}

#[test]
fn anything_else_is_refused() {
	let too_long = "a".repeat(256);
	for name in [
		"",
		"x;dmarc=pass",
		"x(y)header.from=bank.example",
		"x y",
		"x\"y",
		"[]",
		"[1.2.3.4",
		"1.2.3.4]",
		"[a;b]",
		"mx.example.org\r\nX-Injected: yes",
		"mx.example.org\nX-Injected: yes",
		"mx.example.org\rX",
		"mx.exämple.org",
		"mx.example.org\0",
		too_long.as_str(),
	] {
		assert!(!is_helo_identity(name), "{name}");
	}
}
