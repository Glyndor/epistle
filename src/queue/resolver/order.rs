//! Which addresses of an exchanger or a relay are tried, and in which order.

use std::net::SocketAddr;

use crate::config::AddressFamily;

/// `[queue] address_family` leaves none of a server's addresses to try.
#[derive(Debug)]
pub(in crate::queue) struct FamilyExcluded;

impl std::fmt::Display for FamilyExcluded {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("[queue] address_family allows none of the addresses")
	}
}

impl std::error::Error for FamilyExcluded {}

/// The `addresses` to try, in order. The first is the one the resolver put
/// first, or the first of the preferred family, and the second is of the
/// other family when there is one, so the first two are not both of a family
/// this host or the network cannot use.
pub(in crate::queue) fn arrange(
	family: AddressFamily,
	mut addresses: Vec<SocketAddr>,
) -> std::io::Result<Vec<SocketAddr>> {
	let published = addresses.len();
	addresses.retain(|address| family.admits(*address));
	if addresses.is_empty() && published > 0 {
		return Err(std::io::Error::new(
			std::io::ErrorKind::AddrNotAvailable,
			FamilyExcluded,
		));
	}
	// The family of the connection an address opens.
	let ipv4 = |address: &SocketAddr| address.ip().to_canonical().is_ipv4();
	let preferred = match family {
		AddressFamily::PreferIpv4 => addresses.iter().position(ipv4),
		AddressFamily::PreferIpv6 => addresses.iter().position(|address| !ipv4(address)),
		AddressFamily::Any | AddressFamily::Ipv4Only | AddressFamily::Ipv6Only => None,
	};
	if let Some(index) = preferred {
		let address = addresses.remove(index);
		addresses.insert(0, address);
	}
	let Some(first) = addresses.first().map(ipv4) else {
		return Ok(addresses);
	};
	if let Some(index) = addresses.iter().position(|address| ipv4(address) != first) {
		let other = addresses.remove(index);
		addresses.insert(1, other);
	}
	Ok(addresses)
}
