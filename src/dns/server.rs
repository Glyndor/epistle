//! What the checks of a domain expect of the server that handles its mail.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::Config;

/// The server as the configuration describes it, for one domain.
#[derive(Debug, Clone, Copy)]
pub struct Server<'a> {
	/// The mail hostname.
	pub hostname: &'a str,
	/// The configured public IPv4 address, if any.
	pub public_ipv4: Option<Ipv4Addr>,
	/// The configured public IPv6 address, if any.
	pub public_ipv6: Option<Ipv6Addr>,
	/// The exchangers `mx_expected` lists for the domain. Empty when the MX
	/// is expected to name the hostname.
	pub exchangers: &'a [String],
}

impl<'a> Server<'a> {
	/// A server known by its hostname alone.
	pub fn of(hostname: &'a str) -> Self {
		Server {
			hostname,
			public_ipv4: None,
			public_ipv6: None,
			exchangers: &[],
		}
	}

	/// The server `config` describes for `domain`, under `hostname`.
	pub fn configured(config: &'a Config, hostname: &'a str, domain: &str) -> Self {
		Server {
			hostname,
			public_ipv4: config.public_ipv4,
			public_ipv6: config.public_ipv6,
			exchangers: config.mx_expected_for(domain),
		}
	}
}
