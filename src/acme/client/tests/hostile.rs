//! The answers of a CA that is hostile or broken, as the client reads them:
//! what is refused before anything is sent to it, what is sent again and how
//! often, and what ends a wait.
//!
//! Answers that come over HTTP go through the fake CA of the refusal tests,
//! so the production transport reads them. The URLs a CA names are checked on
//! a scripted transport, which fails on any request it was not told to expect.

use super::base::registered_client;
use super::problem::{Answer, client, fake_ca, problem};
use super::*;
use crate::test_support::fixtures;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;

const ACCOUNT: &str = "https://acme.example/acct/1";
const ORDER: &str = "https://acme.example/order/7";

/// The answer of a scripted CA: the status, a nonce, the `Location` when one
/// is given, and the body.
fn scripted(status: u16, location: Option<&str>, body: &[u8]) -> PostResponse {
	PostResponse {
		nonce: fixtures::nonce().to_string(),
		location: location.map(str::to_string),
		status,
		body: body.to_vec(),
	}
}

/// An order that names no authorization and finalizes at `finalize`.
fn order_json(finalize: &str) -> String {
	format!(r#"{{"status":"pending","authorizations":[],"finalize":"{finalize}"}}"#)
}

/// The posts of a scripted CA whose account is registered and whose order
/// is answered with `order`, in the order given.
fn new_order_posts(order: Vec<PostResponse>) -> HashMap<String, VecDeque<PostResponse>> {
	let mut posts = HashMap::new();
	posts.insert(
		"https://acme.example/new-acct".to_string(),
		VecDeque::from([scripted(201, Some(ACCOUNT), b"{}")]),
	);
	posts.insert("https://acme.example/new-order".to_string(), order.into());
	posts
}

#[tokio::test]
async fn an_answer_over_the_body_cap_is_refused() {
	let (base, _) = fake_ca(
		Answer::Created(ACCOUNT.into()),
		Answer::Raw {
			status: 201,
			location: Some(ORDER.into()),
			with_nonce: true,
			body: vec![b' '; 1024 * 1024 + 1],
		},
	)
	.await;
	let client = client(&base).await;
	client
		.register(&["admin@example.org".to_string()])
		.await
		.expect("register");

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("an answer over the body cap must fail");
	assert!(
		matches!(&error, AcmeError::Transport(message) if message.contains("body cap")),
		"{error:?}"
	);
}

#[tokio::test]
async fn an_order_answer_that_is_not_json_is_refused() {
	let (base, _) = fake_ca(
		Answer::Created(ACCOUNT.into()),
		Answer::Raw {
			status: 201,
			location: Some(ORDER.into()),
			with_nonce: true,
			body: b"<html><body>Service Unavailable</body></html>".to_vec(),
		},
	)
	.await;
	let client = client(&base).await;
	client
		.register(&["admin@example.org".to_string()])
		.await
		.expect("register");

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("an order that is not JSON must fail");
	assert!(matches!(error, AcmeError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn an_order_answer_of_another_json_type_is_refused() {
	// A JSON array is not an order: the fields an order needs are missing.
	let (base, _) = fake_ca(
		Answer::Created(ACCOUNT.into()),
		Answer::Raw {
			status: 201,
			location: Some(ORDER.into()),
			with_nonce: true,
			body: br#"["mail.example.org"]"#.to_vec(),
		},
	)
	.await;
	let client = client(&base).await;
	client
		.register(&["admin@example.org".to_string()])
		.await
		.expect("register");

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("an answer of another JSON type must fail");
	assert!(matches!(error, AcmeError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn an_answer_without_a_replay_nonce_is_refused() {
	// The next request cannot be signed without a nonce, so the answer that
	// carries none ends the order rather than being sent on with an empty one.
	let (base, _) = fake_ca(
		Answer::Created(ACCOUNT.into()),
		Answer::Raw {
			status: 201,
			location: Some(ORDER.into()),
			with_nonce: false,
			body: b"{}".to_vec(),
		},
	)
	.await;
	let client = client(&base).await;
	client
		.register(&["admin@example.org".to_string()])
		.await
		.expect("register");

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("an answer without a nonce must fail");
	assert!(
		matches!(&error, AcmeError::Transport(message) if message.contains("Replay-Nonce")),
		"{error:?}"
	);
}

#[tokio::test]
async fn a_bad_nonce_that_never_clears_ends_after_a_fixed_number_of_retries() {
	let (base, order_posts) = fake_ca(
		Answer::Created(ACCOUNT.into()),
		Answer::Refused(
			400,
			problem(
				"urn:ietf:params:acme:error:badNonce",
				"JWS has an invalid anti-replay nonce",
			),
		),
	)
	.await;
	let client = client(&base).await;
	client
		.register(&["admin@example.org".to_string()])
		.await
		.expect("register");

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("a bad nonce that never clears must fail");
	assert!(error.to_string().contains("badNonce"), "{error}");
	assert_eq!(
		order_posts.load(Ordering::SeqCst),
		BAD_NONCE_RETRIES + 1,
		"the request is sent once and then retried a fixed number of times"
	);
}

#[tokio::test]
async fn a_bad_nonce_is_sent_again_and_the_order_goes_on() {
	let refused = problem(
		"urn:ietf:params:acme:error:badNonce",
		"JWS has an invalid anti-replay nonce",
	);
	let posts = new_order_posts(vec![
		scripted(400, None, refused.as_bytes()),
		scripted(
			201,
			Some(ORDER),
			order_json("https://acme.example/finalize/7").as_bytes(),
		),
	]);
	let client = registered_client(posts).await;

	let (order, url) = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect("the order goes on after one bad nonce");
	assert_eq!(url, ORDER);
	assert_eq!(order.finalize, "https://acme.example/finalize/7");
}

#[tokio::test]
async fn a_finalize_url_without_https_is_refused_before_it_is_posted_to() {
	let finalize = "http://acme.example/finalize/7";
	let posts = new_order_posts(vec![scripted(
		201,
		Some(ORDER),
		order_json(finalize).as_bytes(),
	)]);
	let client = registered_client(posts).await;

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("a finalize URL without https must be refused");
	assert!(
		matches!(&error, AcmeError::RefusedUrl { url, .. } if url.as_str() == finalize),
		"{error:?}"
	);
}

#[tokio::test]
async fn a_finalize_url_on_the_metadata_address_is_refused_before_it_is_posted_to() {
	// The metadata address is a literal the policy refuses for any CA
	// directory, so the signed request never goes there.
	let finalize = "https://169.254.169.254/finalize/7";
	let posts = new_order_posts(vec![scripted(
		201,
		Some(ORDER),
		order_json(finalize).as_bytes(),
	)]);
	let client = registered_client(posts).await;

	let error = client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect_err("a finalize URL on the metadata address must be refused");
	assert!(
		matches!(&error, AcmeError::RefusedUrl { url, .. } if url.as_str() == finalize),
		"{error:?}"
	);
}

#[tokio::test]
async fn a_redirect_of_the_finalize_request_is_not_followed_to_another_host() {
	// The finalize URL is on the CA's own host, and the CA answers it with a
	// redirect to another host. The client reports the redirect and posts to
	// no other host: the scripted transport panics on a URL it was not given.
	let finalize = "https://acme.example/finalize/7";
	let mut posts = new_order_posts(vec![scripted(
		201,
		Some(ORDER),
		order_json(finalize).as_bytes(),
	)]);
	posts.insert(
		finalize.to_string(),
		VecDeque::from([scripted(
			307,
			Some("https://other.example.net/finalize/7"),
			b"",
		)]),
	);
	let client = registered_client(posts).await;
	client
		.new_order(&["mail.example.org".to_string()])
		.await
		.expect("order");

	let error = client
		.finalize(finalize, "csr")
		.await
		.expect_err("a redirect must not be followed");
	assert!(
		matches!(&error, AcmeError::Transport(message) if message.contains("redirects are not followed")),
		"{error:?}"
	);
}

#[tokio::test]
async fn an_order_that_stays_in_processing_ends_after_its_polls() {
	let mut posts = new_order_posts(vec![scripted(
		201,
		Some(ORDER),
		order_json("https://acme.example/finalize/7").as_bytes(),
	)]);
	posts.insert(
		ORDER.to_string(),
		VecDeque::from([scripted(
			200,
			None,
			br#"{"status":"processing","finalize":"https://acme.example/finalize/7"}"#,
		)]),
	);
	let client = registered_client(posts).await;
	let initial: Order = serde_json::from_slice(
		br#"{"status":"processing","finalize":"https://acme.example/finalize/7"}"#,
	)
	.expect("order");

	let error = client
		.poll_order(ORDER, &initial, 2)
		.await
		.expect_err("an order that never leaves processing must end");
	assert!(error.to_string().contains("not valid in time"), "{error}");
}
