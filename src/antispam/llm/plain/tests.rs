//! The plain resolver, driven with addresses written as numbers so no DNS
//! lookup is made.

use std::net::{IpAddr, SocketAddr};

use reqwest::dns::{Name, Resolve};

use super::PlainResolver;

/// The addresses the resolver hands back for `host`, or `None` when it refuses.
async fn resolved(host: &str, allow_private: bool) -> Option<Vec<SocketAddr>> {
	let Ok(name) = host.parse::<Name>() else {
		panic!("{host} is not a host name");
	};
	PlainResolver { allow_private }
		.resolve(name)
		.await
		.ok()
		.map(|addresses| addresses.collect())
}

#[tokio::test]
async fn a_private_address_is_refused_without_the_option() {
	assert_eq!(resolved("10.0.0.5", false).await, None);
}

#[tokio::test]
async fn a_private_address_is_accepted_with_the_option() {
	let expected: SocketAddr = "10.0.0.5:0".parse().expect("address");
	assert_eq!(resolved("10.0.0.5", true).await, Some(vec![expected]));
}

#[tokio::test]
async fn a_public_address_is_refused_even_with_the_option() {
	assert_eq!(resolved("8.8.8.8", true).await, None);
}

#[tokio::test]
async fn a_loopback_address_is_accepted_without_the_option() {
	let expected: SocketAddr = "127.0.0.1:0".parse().expect("address");
	assert_eq!(resolved("127.0.0.1", false).await, Some(vec![expected]));
}

/// The same ranges as the endpoint table, first and last address and the
/// neighbours outside, with whether the operator's network accepts them.
const RANGES: &[(&str, bool)] = &[
	("127.0.0.0", true),
	("127.255.255.255", true),
	("126.255.255.255", false),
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
	("169.254.169.254", false),
	("169.254.0.0", false),
	("0.0.0.0", false),
	("224.0.0.0", false),
	("255.255.255.255", false),
	("192.0.2.1", false),
	("8.8.8.8", false),
	("::1", true),
	("fc00::", true),
	("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
	("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
	("fe80::", false),
	("ff02::1", false),
	("::ffff:169.254.169.254", false),
	("::ffff:10.0.0.5", true),
	("64:ff9b::a9fe:a9fe", false),
	("64:ff9b::a00:5", true),
];

#[tokio::test]
async fn numeric_addresses_follow_the_operator_network_table() {
	for (text, operator) in RANGES {
		let ip: IpAddr = text.parse().expect(text);
		let expected = SocketAddr::new(ip, 0);
		let loopback = ip.is_loopback();
		assert_eq!(
			resolved(text, false).await,
			loopback.then(|| vec![expected]),
			"{text} without the option"
		);
		assert_eq!(
			resolved(text, true).await,
			(loopback || *operator).then(|| vec![expected]),
			"{text} with the option"
		);
	}
}

#[tokio::test]
async fn an_ipv4_loopback_written_as_ipv6_is_accepted_without_the_option() {
	let expected: SocketAddr = "[::ffff:127.0.0.1]:0".parse().expect("address");
	assert_eq!(
		resolved("::ffff:127.0.0.1", false).await,
		Some(vec![expected])
	);
}

#[tokio::test]
async fn a_link_local_address_is_refused_even_with_the_option() {
	assert_eq!(resolved("169.254.169.254", true).await, None);
	assert_eq!(resolved("::ffff:169.254.169.254", true).await, None);
}

#[tokio::test]
async fn a_name_resolving_to_loopback_is_accepted_without_the_option() {
	let addresses = resolved("localhost", false)
		.await
		.expect("localhost resolves to loopback");
	assert!(!addresses.is_empty());
	assert!(
		addresses.iter().all(|address| address.ip().is_loopback()),
		"{addresses:?}"
	);
}
