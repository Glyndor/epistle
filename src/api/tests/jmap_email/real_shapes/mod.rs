//! `Email/get` and `Email/query` over mail shaped the way real Outlook and
//! Gmail messages are: folded RFC 2047 subjects, Latin-1 quoted-printable
//! bodies, nested `related` and `alternative` trees, long Exchange header
//! blocks and reply chains. Every message is invented
//! (`tests/fixtures/mime/`): example domains and made-up people only.

mod headers;
mod structure;
mod subject;
mod thread;

use crate::api::router;
use crate::api::tests::base::{TOKEN, request_with_body, test_state};
use crate::imap::mailbox;
use crate::storage::MessageCrypto;
use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

const LATIN1: &[u8] = include_bytes!("../../../../../tests/fixtures/mime/latin1_subject_qp.eml");
const NESTED: &[u8] = include_bytes!("../../../../../tests/fixtures/mime/nested_docx_inline.eml");
const EXCHANGE: &[u8] = include_bytes!("../../../../../tests/fixtures/mime/exchange_headers.eml");
const REPLY: &[u8] = include_bytes!("../../../../../tests/fixtures/mime/reply_thread.eml");
const RELATED: &[u8] = include_bytes!("../../../../../tests/fixtures/mime/related_folded_tab.eml");

const MAIL: &str = "urn:ietf:params:jmap:mail";

/// The INBOX of `alice` holding some messages, behind the real JMAP router.
struct Store {
	// Keep the directory alive for as long as the router uses it.
	_dir: tempfile::TempDir,
	app: Router,
}

impl Store {
	/// Store `messages` in order and return the JMAP id of each.
	fn open(messages: &[&[u8]]) -> (Self, Vec<String>) {
		let dir = tempfile::tempdir().expect("tempdir");
		let ids = messages
			.iter()
			.map(|raw| {
				mailbox::append(
					dir.path(),
					"alice",
					"INBOX",
					&[],
					raw,
					&MessageCrypto::disabled(),
				)
				.expect("append")
				.to_string()
			})
			.collect();
		let app = router(test_state(dir.path(), 0));
		(Store { _dir: dir, app }, ids)
	}

	/// The arguments of the response to one JMAP method call on `alice`.
	async fn call(&self, method: &str, mut args: Value) -> Value {
		args["accountId"] = json!("alice");
		let request = json!({"using": [MAIL], "methodCalls": [[method, args, "c1"]]});
		let (status, body) = request_with_body(
			&self.app,
			"POST",
			"/jmap/api",
			Some(TOKEN.as_str()),
			Some(request),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
		let response = &body["methodResponses"][0];
		assert_eq!(response[0], method, "{response}");
		response[1].clone()
	}

	/// The Email object of `id`; `args` are extra `Email/get` arguments.
	async fn get(&self, id: &str, mut args: Value) -> Value {
		args["ids"] = json!([id]);
		let result = self.call("Email/get", args).await;
		assert_eq!(result["notFound"], json!([]), "{result}");
		result["list"][0].clone()
	}

	/// The ids `Email/query` returns for the `text` filter.
	async fn text_search(&self, text: &str) -> Value {
		let result = self
			.call("Email/query", json!({"filter": {"text": text}}))
			.await;
		result["ids"].clone()
	}
}

/// The raw `(name, value)` fields of the root part, as `Email/get` lists them
/// with `bodyProperties: ["partId", "headers"]`.
fn fields(email: &Value) -> Vec<(String, String)> {
	email["bodyStructure"]["headers"]
		.as_array()
		.expect("headers")
		.iter()
		.map(|field| {
			(
				field["name"].as_str().expect("name").to_string(),
				field["value"].as_str().expect("value").to_string(),
			)
		})
		.collect()
}

/// The values of every field named exactly `name`, in order, case included.
fn values<'a>(fields: &'a [(String, String)], name: &str) -> Vec<&'a str> {
	fields
		.iter()
		.filter(|(field, _)| field == name)
		.map(|(_, value)| value.as_str())
		.collect()
}
