//! Which addresses of an exchanger are tried, and in which order.

use std::net::SocketAddr;

use super::*;
use crate::config::AddressFamily;

const V6A: &str = "[2001:db8::1]:25";
const V6B: &str = "[2001:db8::2]:25";
const V4A: &str = "192.0.2.1:25";
const V4B: &str = "192.0.2.2:25";

fn list(addresses: &[&str]) -> Vec<SocketAddr> {
	addresses
		.iter()
		.map(|address| address.parse().expect("socket address"))
		.collect()
}

#[test]
fn the_addresses_follow_the_setting_and_alternate_the_family() {
	use AddressFamily::{Any, Ipv4Only, Ipv6Only, PreferIpv4, PreferIpv6};
	for (family, published, tried) in [
		(Any, [V6A, V6B, V4A], vec![V6A, V4A, V6B]),
		(Any, [V4A, V4B, V6A], vec![V4A, V6A, V4B]),
		(Any, [V6A, V4A, V6B], vec![V6A, V4A, V6B]),
		(PreferIpv4, [V6A, V6B, V4A], vec![V4A, V6A, V6B]),
		(PreferIpv6, [V4A, V4B, V6A], vec![V6A, V4A, V4B]),
		(Ipv4Only, [V6A, V4A, V4B], vec![V4A, V4B]),
		(Ipv6Only, [V4A, V6A, V6B], vec![V6A, V6B]),
	] {
		let arranged = arrange(family, list(&published)).expect("addresses of an allowed family");
		assert_eq!(arranged, list(&tried), "{family:?} {published:?}");
	}
}

#[tokio::test]
async fn an_exchanger_with_only_the_excluded_family_names_the_setting() {
	let hosts = ["mx.example.net".to_string()];
	let result = first_reachable("example.net", &hosts, |_| async {
		arrange(AddressFamily::Ipv4Only, list(&[V6A]))
	})
	.await;
	assert_eq!(
		result,
		Err(DeliveryError::Transient(
			"4.4.4 [queue] address_family allows none of the addresses of the mail server \
			 mx.example.net"
				.into()
		))
	);
}

#[tokio::test(start_paused = true)]
async fn two_silent_ipv6_addresses_do_not_keep_ipv4_from_being_tried() {
	let addresses = arrange(AddressFamily::Any, list(&[V6A, V6B, V4A])).expect("addresses");
	let started = tokio::time::Instant::now();
	let reached = connect_any(&addresses, |address| async move {
		if address.is_ipv6() {
			std::future::pending::<()>().await;
		}
		Ok(address)
	})
	.await;
	assert_eq!(reached.expect("the IPv4 address"), list(&[V4A])[0]);
	assert_eq!(started.elapsed(), timeouts::CONNECT / 2);
}

/// `::ffff:a.b.c.d` opens an IPv4 connection, so every setting takes it for
/// an IPv4 address.
#[test]
fn an_ipv4_address_written_as_ipv6_counts_as_ipv4() {
	use AddressFamily::{Any, Ipv4Only, Ipv6Only, PreferIpv4, PreferIpv6};
	const MAPPED: &str = "[::ffff:192.0.2.9]:25";
	for (family, tried) in [
		(Any, vec![MAPPED, V6A, V4A]),
		(PreferIpv4, vec![MAPPED, V6A, V4A]),
		(PreferIpv6, vec![V6A, MAPPED, V4A]),
		(Ipv4Only, vec![MAPPED, V4A]),
		(Ipv6Only, vec![V6A]),
	] {
		let arranged = arrange(family, list(&[MAPPED, V4A, V6A])).expect("an allowed address");
		assert_eq!(arranged, list(&tried), "{family:?}");
	}
	assert!(arrange(Ipv6Only, list(&[MAPPED])).is_err());
}
