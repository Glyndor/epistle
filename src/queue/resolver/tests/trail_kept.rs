//! How many of the addresses a conversation tried are kept for its log.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use super::*;

fn ip(last: u8) -> IpAddr {
	IpAddr::from([192, 0, 2, last])
}

fn kept(tried: &trail::Trail) -> Vec<(IpAddr, bool)> {
	tried
		.lock()
		.expect("trail")
		.iter()
		.map(|attempt| (attempt.address, attempt.error.is_some()))
		.collect()
}

#[tokio::test]
async fn of_many_refused_addresses_the_first_seven_and_the_last_are_kept() {
	let tried = trail::Trail::default();
	trail::keeping(Arc::clone(&tried), async {
		for last in 1..=20 {
			trail::Attempt::on(ip(last)).ended(Some("refused".to_string()));
		}
	})
	.await;
	let expected: Vec<(IpAddr, bool)> = (1..=7).chain([20]).map(|n| (ip(n), true)).collect();
	assert_eq!(kept(&tried), expected);
}

#[tokio::test]
async fn the_address_that_answered_is_kept_however_late() {
	let addresses: Vec<SocketAddr> = (1..=10).map(|n| SocketAddr::new(ip(n), 25)).collect();
	let answering = addresses[9];
	let tried = trail::Trail::default();
	let reached = trail::keeping(
		Arc::clone(&tried),
		connect_any(&addresses, |to| async move {
			match to == answering {
				true => Ok(()),
				false => Err(std::io::ErrorKind::ConnectionRefused.into()),
			}
		}),
	)
	.await;
	reached.expect("the tenth address");
	let kept = kept(&tried);
	assert_eq!(kept.len(), 8);
	assert_eq!(kept.last(), Some(&(ip(10), false)));
}
