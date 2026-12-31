//! `[queue] address_family`: which of a server's IPv4 and IPv6 addresses
//! outbound delivery connects to.

use std::net::SocketAddr;

use serde::Deserialize;

/// The address families outbound delivery uses, and which it tries first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddressFamily {
	/// Both, in the order the resolver gives the addresses (the default).
	#[default]
	Any,
	/// Both, an IPv4 address first when there is one.
	PreferIpv4,
	/// Both, an IPv6 address first when there is one.
	PreferIpv6,
	/// IPv4 alone, for exchangers and relays.
	Ipv4Only,
	/// IPv6 alone, for exchangers and relays.
	Ipv6Only,
}

impl AddressFamily {
	/// Whether a connection to `address` is allowed. An IPv4 address written
	/// as IPv6 (`::ffff:a.b.c.d`) opens an IPv4 connection and counts as one.
	pub fn admits(self, address: SocketAddr) -> bool {
		let address = address.ip().to_canonical();
		match self {
			AddressFamily::Ipv4Only => address.is_ipv4(),
			AddressFamily::Ipv6Only => address.is_ipv6(),
			AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => true,
		}
	}

	/// Whether one family is switched off.
	pub fn restricts(self) -> bool {
		matches!(self, AddressFamily::Ipv4Only | AddressFamily::Ipv6Only)
	}
}

impl crate::config::Config {
	/// What the published records say that `address_family` does not do: the
	/// SPF record authorizes, through `mx`, every address of the hostname,
	/// that of a family switched off included.
	pub(crate) fn address_family_warnings(&self) -> Vec<String> {
		let roles = self.roles();
		let lists_mx = self
			.domains
			.iter()
			.any(|domain| roles.of_name(domain).spf().contains(" mx "));
		let (setting, address) = match self.queue.address_family {
			AddressFamily::Ipv4Only => (
				"ipv4-only",
				self.public_ipv6.map(|address| address.to_string()),
			),
			AddressFamily::Ipv6Only => (
				"ipv6-only",
				self.public_ipv4.map(|address| address.to_string()),
			),
			AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => {
				return Vec::new();
			}
		};
		match address {
			Some(address) if lists_mx => vec![format!(
				"[queue] address_family is {setting}, so no mail leaves from {address}, but the \
				 SPF record still authorizes it: it lists the addresses of {} through mx",
				self.hostname
			)],
			_ => Vec::new(),
		}
	}
}
