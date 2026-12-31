//! A Namecheap answer that does not parse names the provider and never a
//! value it holds, even when the value sits in the broken part of the XML.

use super::xml::parse_response;
use crate::dns::providers::answer::response;

const SECRET: &str = "7f3c9e1a5b2d8064";

#[tokio::test]
async fn a_secret_in_a_broken_answer_is_not_in_the_error_of_parse_response() {
	let body = format!(
		"<ApiResponse Status=\"OK\"><CommandResponse><DomainDNSGetHostsResult><host Name=\"@\" Address=\"{SECRET}\""
	);
	let error = parse_response(response(&body))
		.await
		.err()
		.expect("the broken answer is refused");
	let message = error.to_string();
	assert!(
		message.contains("Namecheap answer cannot be parsed"),
		"{message}"
	);
	assert!(!message.contains(SECRET), "{message}");
}
