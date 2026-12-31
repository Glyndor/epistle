//! How the time of one connect is shared by the addresses of a server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::config::AddressFamily;

fn address(last: u8) -> SocketAddr {
	SocketAddr::from(([192, 0, 2, last], 25))
}

fn refused() -> std::io::Error {
	std::io::ErrorKind::ConnectionRefused.into()
}

/// Connect to `addresses`, where those in `silent` never answer and the
/// last one accepts unless it is silent too.
async fn reach(addresses: &[SocketAddr], silent: usize) -> std::io::Result<SocketAddr> {
	connect_any(addresses, |to| async move {
		if addresses[..silent].contains(&to) {
			std::future::pending::<()>().await;
		}
		match Some(&to) == addresses.last() {
			true => Ok(to),
			false => Err(refused()),
		}
	})
	.await
}

/// The second address tried is the one of the other family: its failing
/// must not keep the second IPv4 address from being reached.
#[tokio::test]
async fn an_exchanger_is_reached_after_two_addresses_that_refuse() {
	let v6: SocketAddr = "[2001:db8::1]:25".parse().expect("socket address");
	let addresses =
		arrange(AddressFamily::Any, vec![address(1), address(2), v6]).expect("addresses");
	assert_eq!(addresses, [address(1), v6, address(2)]);
	assert_eq!(reach(&addresses, 0).await.expect("the last"), address(2));
}

#[tokio::test(start_paused = true)]
async fn a_silent_address_takes_half_of_the_time_that_is_left() {
	for (silent, millis) in [(1, 15_000), (2, 22_500)] {
		let addresses: Vec<SocketAddr> = (1..=silent as u8 + 1).map(address).collect();
		let started = tokio::time::Instant::now();
		let reached = reach(&addresses, silent).await;
		assert_eq!(reached.expect("the last"), addresses[silent]);
		assert_eq!(started.elapsed(), Duration::from_millis(millis));
	}
}

#[tokio::test(start_paused = true)]
async fn one_address_has_the_whole_connect_limit() {
	let started = tokio::time::Instant::now();
	let error = reach(&[address(1)], 1).await.expect_err("silent");
	assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
	assert_eq!(started.elapsed(), timeouts::CONNECT);
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_absurd_size_is_tried_on_sixteen_addresses() {
	let addresses: Vec<SocketAddr> = (1..=17).map(address).collect();
	let opened = Mutex::new(Vec::new());
	let result: std::io::Result<()> = connect_any(&addresses, |to| {
		opened.lock().expect("opened").push(to);
		async { Err(refused()) }
	})
	.await;
	result.expect_err("all refuse");
	assert_eq!(*opened.lock().expect("opened"), addresses[..16]);
}

#[tokio::test(start_paused = true)]
async fn many_silent_addresses_stay_within_the_connect_limit() {
	let addresses: Vec<SocketAddr> = (1..=50).map(address).collect();
	let started = tokio::time::Instant::now();
	let result: std::io::Result<()> = connect_any(&addresses, |_| std::future::pending()).await;
	assert_eq!(
		result.expect_err("all hang").kind(),
		std::io::ErrorKind::TimedOut
	);
	assert!(started.elapsed() <= timeouts::CONNECT + Duration::from_millis(20));
}

/// The step around the connect started first, so it can end while the last
/// address is still being waited for.
#[tokio::test(start_paused = true)]
async fn an_address_still_waited_for_when_the_step_ends_is_in_the_trail() {
	let tried = trail::Trail::default();
	let addresses = [address(1)];
	trail::keeping(Arc::clone(&tried), async {
		let connect = reach(&addresses, 1);
		tokio::time::timeout(Duration::from_secs(10), connect)
			.await
			.expect_err("the step ends first");
	})
	.await;
	let tried = tried.lock().expect("trail");
	assert_eq!(tried.len(), 1);
	assert!(tried[0].error.is_some());
}
