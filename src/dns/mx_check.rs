//! The MX check of a domain.

use super::{Check, Server};

/// At least one exchanger has to be an expected one: an entry of
/// `mx_expected`, or the hostname when the domain has none.
pub(super) fn expected(domain: &str, hosts: &[String], server: &Server<'_>) -> Check {
	let wanted: Vec<&str> = if server.exchangers.is_empty() {
		vec![server.hostname]
	} else {
		server
			.exchangers
			.iter()
			.map(|host| host.trim_end_matches('.'))
			.collect()
	};
	let found = wanted
		.iter()
		.find(|name| hosts.iter().any(|host| host.eq_ignore_ascii_case(name)));
	match found {
		Some(name) => Check::ok("MX", domain, format!("→ {name}")),
		None if hosts.is_empty() => Check::missing("MX", domain, "no MX records"),
		None => Check::missing(
			"MX",
			domain,
			format!(
				"MX present but not {}: {}",
				wanted.join(" or "),
				hosts.join(", ")
			),
		),
	}
}
