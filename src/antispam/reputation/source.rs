//! The source network of a connection, and the domains whose senders are
//! judged one by one.

use std::net::IpAddr;

/// The network a spam observation is capped by: the /24 of an IPv4 client,
/// the /64 of an IPv6 one. An IPv4-mapped address is its IPv4 network.
pub fn source_network(ip: IpAddr) -> String {
	match ip.to_canonical() {
		IpAddr::V4(v4) => {
			let [a, b, c, _] = v4.octets();
			format!("{a}.{b}.{c}.0/24")
		}
		IpAddr::V6(v6) => {
			let [a, b, c, d, ..] = v6.segments();
			format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
		}
	}
}

/// Whether `domain` is one of the `shared` entries. An entry is a domain,
/// compared whole, or `*.example.net`, which names every subdomain of
/// `example.net` and not the domain itself. Both are lower case.
pub fn is_shared(shared: &[String], domain: &str) -> bool {
	shared.iter().any(|entry| match entry.strip_prefix("*.") {
		Some(suffix) => domain
			.strip_suffix(suffix)
			.is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
		None => entry == domain,
	})
}
