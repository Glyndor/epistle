//! Each class of failed lookup is told apart, and a report reads it.

use std::time::Duration;

use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use tokio::net::TcpListener;

use super::DnsLookup;
use super::failure::{FailureClass, classify, observed};
use super::server::{self, Reply};

#[test]
fn every_class_of_resolver_error_is_told_apart() {
	for (error, class) in [
		(NetError::Timeout, FailureClass::Timeout),
		(
			NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
			FailureClass::ServerFailure,
		),
		(
			NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
			FailureClass::Refused,
		),
		(NetError::Dns(DnsError::DnssecBogus), FailureClass::Bogus),
		(NetError::NoConnections, FailureClass::Other),
	] {
		assert_eq!(classify(&error), class, "{error}");
	}
}

#[tokio::test]
async fn a_server_that_fails_is_reported_as_a_server_failure() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	let (answer, class) = observed(dns.txt("example.org")).await;
	assert!(answer.is_err());
	assert_eq!(class, Some(FailureClass::ServerFailure));
	let checks = crate::dns::check_domain("example.org", "mail.example.org", &[], &dns).await;
	assert!(
		checks
			.iter()
			.all(|check| check.detail == "lookup failed (server failure)"),
		"{checks:?}"
	);
}

#[tokio::test]
async fn a_server_that_never_answers_is_reported_as_a_timeout() {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	// The connections are accepted and held, so every query goes unanswered.
	let held = tokio::spawn(async move {
		let mut streams = Vec::new();
		while let Ok((stream, _)) = listener.accept().await {
			streams.push(stream);
		}
	});
	let dns = server::resolver(port);
	let (answer, class) =
		tokio::time::timeout(Duration::from_secs(30), observed(dns.txt("example.org")))
			.await
			.expect("the resolver gives up");
	held.abort();
	assert!(answer.is_err());
	assert_eq!(class, Some(FailureClass::Timeout));
}

#[tokio::test]
async fn two_lookups_failing_at_once_each_name_their_own_class() {
	let failing = server::resolver(server::spawn(|_| Reply::Failed).await);
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let silent = server::resolver(listener.local_addr().expect("addr").port());
	// The connections are accepted and held, so every query goes unanswered.
	let held = tokio::spawn(async move {
		let mut streams = Vec::new();
		while let Ok((stream, _)) = listener.accept().await {
			streams.push(stream);
		}
	});
	let both = async {
		tokio::join!(
			observed(silent.txt("example.org")),
			observed(failing.txt("example.net"))
		)
	};
	let ((_, timeout), (_, failure)) = tokio::time::timeout(Duration::from_secs(30), both)
		.await
		.expect("the resolver gives up");
	held.abort();
	assert_eq!(timeout, Some(FailureClass::Timeout));
	assert_eq!(failure, Some(FailureClass::ServerFailure));
}
