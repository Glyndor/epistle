//! A DKIM name delegated by CNAME to another zone is a published key, and a
//! CNAME loop is not.

use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::rdata::{CNAME, TXT};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

use super::server::{self, Reply};
use crate::dns::{Check, Status, check_domain};

const SELECTOR: &str = "mail._domainkey.example.org.";

fn name(text: &str) -> Name {
	Name::from_ascii(text).expect("name")
}

fn alias(from: &str, to: &str) -> Record {
	Record::from_rdata(name(from), 300, RData::CNAME(CNAME(name(to))))
}

/// A key record with no `v=` tag, which is optional.
fn key(at: &str) -> Record {
	Record::from_rdata(
		name(at),
		300,
		RData::TXT(
			TXT::try_new(std::iter::once(b"k=ed25519; p=AAAA".as_slice()))
				.expect("a short TXT record"),
		),
	)
}

/// The DKIM check against a server that answers the TXT query of the
/// selector with `records` and every other query with nothing.
async fn dkim(records: Vec<Record>) -> Check {
	let port = server::spawn(move |query: &Message| {
		let asked = query.queries.first().is_some_and(|question| {
			question.query_type() == RecordType::TXT
				&& question.name().to_ascii().eq_ignore_ascii_case(SELECTOR)
		});
		Reply::Answers(if asked { records.clone() } else { Vec::new() })
	})
	.await;
	let dns = server::resolver(port);
	check_domain(
		"example.org",
		"mail.example.org",
		&["mail".to_string()],
		&dns,
	)
	.await
	.into_iter()
	.find(|check| check.kind == "DKIM mail")
	.expect("a DKIM check")
}

#[tokio::test]
async fn a_key_one_cname_away_is_published() {
	let check = dkim(vec![
		alias(SELECTOR, "mail.keys.example.net."),
		key("mail.keys.example.net."),
	])
	.await;
	assert_eq!(check.status, Status::Ok, "{check:?}");
}

#[tokio::test]
async fn a_key_two_cnames_away_is_published() {
	let check = dkim(vec![
		alias(SELECTOR, "mail.keys.example.net."),
		alias("mail.keys.example.net.", "k1.signer.example.com."),
		key("k1.signer.example.com."),
	])
	.await;
	assert_eq!(check.status, Status::Ok, "{check:?}");
}

#[tokio::test]
async fn a_cname_loop_is_not_a_published_key() {
	let check = dkim(vec![
		alias(SELECTOR, "mail.keys.example.net."),
		alias("mail.keys.example.net.", SELECTOR),
	])
	.await;
	assert_ne!(check.status, Status::Ok, "{check:?}");
}
