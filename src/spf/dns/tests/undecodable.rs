//! A name that cannot be put on the wire is an absence, not a failure.
//!
//! The HELO name of a client is text the client chose, and the SPF check of
//! a null reverse-path looks it up as it came. RFC 7208 section 4.3 says a
//! domain that is not a well-formed name is evaluated as `none`. A name that
//! cannot be encoded never reaches a server, so a retry cannot change the
//! answer: reporting it as a temporary failure made every bounce from such a
//! host wait for a retry that never ends.

use std::net::{IpAddr, Ipv4Addr};

use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::rdata::A;
use hickory_resolver::proto::rr::{RData, Record, RecordType};

use super::server::{self, Reply};
use super::{DnsFailure, DnsLookup};

fn nothing(_: &Message) -> Reply {
	Reply::Answers(Vec::new())
}

#[tokio::test]
async fn a_name_with_an_underscore_in_a_label_is_looked_up_like_any_other() {
	let port = server::spawn(nothing).await;
	let dns = server::resolver(port);
	assert_eq!(dns.txt("host_name.example.com").await, Ok(Vec::new()));
}

#[tokio::test]
async fn a_label_longer_than_the_wire_allows_is_an_absence_and_not_a_failure() {
	let port = server::spawn(nothing).await;
	let dns = server::resolver(port);
	let label = "a".repeat(64);
	assert_eq!(
		dns.txt(&format!("{label}.example.com")).await,
		Ok(Vec::new())
	);
}

#[tokio::test]
async fn a_resolver_that_fails_is_still_a_temporary_failure() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	assert_eq!(
		dns.txt("mail.example.com").await,
		Err(DnsFailure::Temporary)
	);
}

#[tokio::test]
async fn an_internationalized_name_is_still_asked_for_under_its_punycode_form() {
	let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
	let seen = std::sync::Arc::clone(&asked);
	let port = server::spawn(move |query: &Message| {
		if let Some(question) = query.queries.first() {
			seen.lock()
				.expect("lock")
				.push(question.name().to_ascii().to_ascii_lowercase());
		}
		Reply::Answers(Vec::new())
	})
	.await;
	let dns = server::resolver(port);
	assert_eq!(dns.txt("bücher.example").await, Ok(Vec::new()));
	let asked = asked.lock().expect("lock");
	assert!(
		asked.iter().any(|name| name.contains("xn--bcher-kva")),
		"the server was asked for {asked:?}"
	);
}

#[tokio::test]
async fn a_trailing_dot_ends_the_name_and_is_looked_up_as_the_name() {
	let port = server::spawn(|query: &Message| {
		let Some(question) = query.queries.first() else {
			return Reply::Answers(Vec::new());
		};
		if question.query_type() != RecordType::A {
			return Reply::Answers(Vec::new());
		}
		Reply::Answers(vec![Record::from_rdata(
			question.name().clone(),
			300,
			RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
		)])
	})
	.await;
	let dns = server::resolver(port);
	assert_eq!(
		dns.addresses("mail.example.com.").await,
		Ok(vec![IpAddr::from([192, 0, 2, 7])])
	);
}

#[tokio::test]
async fn a_label_longer_than_the_wire_allows_has_no_address_and_no_failure() {
	let port = server::spawn(|_| Reply::Failed).await;
	let dns = server::resolver(port);
	let label = "a".repeat(64);
	assert_eq!(
		dns.addresses(&format!("{label}.example.org")).await,
		Ok(Vec::new())
	);
}
