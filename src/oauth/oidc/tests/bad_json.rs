//! A response body that is not the JSON expected names the place it failed at,
//! and never a value of the body.

use super::*;

const VALUE: &str = "hunter2-jwk-value";

#[test]
fn a_typed_mismatch_in_a_jwks_body_does_not_quote_the_value() {
	let body = format!("{{\"keys\": \"{VALUE}\"}}");
	let raw = serde_json::from_str::<JwkSet>(&body)
		.err()
		.expect("the body is wrong");
	assert!(raw.to_string().contains(VALUE), "{raw}");

	let error = parse_jwks(&body, Algorithm::Rs256).expect_err("the body is rejected");
	let message = error.to_string();
	assert!(message.starts_with("OIDC malformed JSON: "), "{message}");
	assert!(message.contains("line 1, column "), "{message}");
	assert!(!message.contains(VALUE), "{message}");
}
