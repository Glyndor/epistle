//! Tests for SOCKS5 relay connection (mock proxy on the loopback).

use super::*;
use crate::config::AddressFamily;
use crate::queue::timeouts::Phase;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A mock SOCKS5 proxy that accepts no-auth CONNECT and then echoes payload.
async fn mock_socks_proxy(reply_code: u8) -> String {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let addr = listener.local_addr().expect("addr").to_string();
	tokio::spawn(async move {
		let (mut sock, _) = listener.accept().await.expect("accept");
		// Greeting.
		let mut greet = [0u8; 3];
		sock.read_exact(&mut greet).await.expect("greet");
		sock.write_all(&[0x05, 0x00]).await.expect("method");
		// CONNECT request: ver,cmd,rsv,atyp,len,host...,port(2).
		let mut head = [0u8; 5];
		sock.read_exact(&mut head).await.expect("req head");
		let mut rest = vec![0u8; head[4] as usize + 2];
		sock.read_exact(&mut rest).await.expect("req rest");
		// Reply with the given code; bound addr 0.0.0.0:0.
		sock.write_all(&[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
			.await
			.expect("reply");
		if reply_code == 0 {
			// Echo one line so the test can confirm the tunnel works.
			let mut buf = [0u8; 4];
			if sock.read_exact(&mut buf).await.is_ok() {
				let _ = sock.write_all(&buf).await;
			}
		}
	});
	addr
}

#[tokio::test]
async fn socks5_connect_tunnels_to_target() {
	let proxy = mock_socks_proxy(0).await;
	let mut stream = relay_connect("mail.example.org", 25, Some(&proxy), AddressFamily::Any)
		.await
		.expect("relay via socks");
	stream.write_all(b"ping").await.expect("write");
	let mut echo = [0u8; 4];
	stream.read_exact(&mut echo).await.expect("read echo");
	assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn socks5_connect_surfaces_proxy_failure() {
	// Reply code 5 == connection refused by the proxy.
	let proxy = mock_socks_proxy(5).await;
	let result = relay_connect("mail.example.org", 25, Some(&proxy), AddressFamily::Any).await;
	assert!(matches!(result, Err(DeliveryError::Transient(_))));
}

#[tokio::test]
async fn direct_relay_connect_refused_is_transient() {
	// Nothing listening on this port: a transient connect error.
	let result = relay_connect("127.0.0.1", 1, None, AddressFamily::Any).await;
	assert!(matches!(result, Err(DeliveryError::Transient(_))));
}

#[tokio::test]
async fn a_configured_smarthost_on_a_private_address_is_reached() {
	// The operator names this destination, so the filter on MX answers does
	// not apply to it.
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	let (connected, accepted) = tokio::join!(
		relay_connect("127.0.0.1", port, None, AddressFamily::Any),
		listener.accept()
	);
	assert!(connected.is_ok());
	assert!(accepted.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_proxy_that_never_answers_gives_up_after_the_connect_wait() {
	// The proxy end of the pipe is kept open and never written to.
	let (mut client, _proxy) = tokio::io::duplex(1024);
	let started = tokio::time::Instant::now();
	let result = socks5_negotiate(&mut client, "mail.example.org", 25).await;
	assert_eq!(
		result,
		Err(DeliveryError::Transient(
			"timed out after 30s waiting for the connection".into()
		))
	);
	assert_eq!(started.elapsed(), crate::queue::timeouts::CONNECT);
}

#[tokio::test]
async fn a_relay_is_reached_only_over_an_allowed_family() {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();

	let refused = relay_connect("127.0.0.1", port, None, AddressFamily::Ipv6Only).await;
	let Err(DeliveryError::Transient(reason)) = refused else {
		panic!("an IPv4 relay is not reached with ipv6-only");
	};
	assert!(reason.starts_with("4.4.4 "), "{reason}");
	assert!(reason.contains("address_family"), "{reason}");

	relay_connect("127.0.0.1", port, None, AddressFamily::Ipv4Only)
		.await
		.map(drop)
		.expect("IPv4 is allowed");
}

#[tokio::test(start_paused = true)]
async fn a_silent_relay_address_leaves_time_for_the_next_and_both_are_noted() {
	use crate::queue::resolver::trail::{self, Trail};

	let addresses: Vec<std::net::SocketAddr> = ["[2001:db8::1]:25", "192.0.2.1:25"]
		.iter()
		.map(|address| address.parse().expect("socket address"))
		.collect();
	let tried = Trail::default();
	let started = tokio::time::Instant::now();
	let reached = trail::keeping(
		std::sync::Arc::clone(&tried),
		connect_relay(
			"relay.example",
			AddressFamily::PreferIpv4,
			addresses,
			|address| async move {
				if address.is_ipv4() {
					std::future::pending::<()>().await;
				}
				Ok(address)
			},
		),
	)
	.await;

	assert!(reached.expect("the IPv6 address").is_ipv6());
	assert_eq!(started.elapsed(), Phase::Connect.limit() / 2);
	let tried = tried.lock().expect("trail");
	let noted: Vec<(String, bool)> = tried
		.iter()
		.map(|attempt| (attempt.address.to_string(), attempt.error.is_some()))
		.collect();
	assert_eq!(
		noted,
		[
			("192.0.2.1".to_string(), true),
			("2001:db8::1".to_string(), false)
		]
	);
}

#[tokio::test]
async fn a_relay_is_reached_at_its_third_address_when_two_refuse() {
	let addresses: Vec<std::net::SocketAddr> = (1..=3)
		.map(|n| std::net::SocketAddr::from(([192, 0, 2, n], 25)))
		.collect();
	let third = addresses[2];
	let reached = connect_relay(
		"relay.example",
		AddressFamily::Any,
		addresses,
		|address| async move {
			match address == third {
				true => Ok(address),
				false => Err(std::io::ErrorKind::ConnectionRefused.into()),
			}
		},
	)
	.await;
	assert_eq!(reached.expect("the third address"), third);
}
