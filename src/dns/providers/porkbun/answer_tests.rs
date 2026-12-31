//! A Porkbun answer that does not parse names the provider and the place it
//! failed at, and never a value it holds.

use super::decode;
use crate::dns::providers::answer::response;

const SECRET: &str = "41729006315";

#[tokio::test]
async fn a_secret_where_a_string_is_expected_is_not_in_the_error_of_decode() {
	let body = format!("{{\"status\": {SECRET}}}");
	let error = decode(response(&body))
		.await
		.err()
		.expect("the answer is refused");
	let message = error.to_string();
	assert!(
		message.contains("Porkbun answer cannot be parsed at line 1, column "),
		"{message}"
	);
	assert!(!message.contains(SECRET), "{message}");
}
