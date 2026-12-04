//! A reply with seven `References`, an `In-Reply-To`, a quoted and an
//! unquoted recipient and three folded `CC` addresses with mixed-case names.

use super::*;

fn ids() -> Vec<String> {
	(1..=7).map(|n| format!("<hilo-{n}@example.org>")).collect()
}

#[tokio::test]
async fn recipients_with_quoted_and_mixed_case_names_are_parsed() {
	let (store, stored) = Store::open(&[REPLY]);
	let email = store.get(&stored[0], json!({})).await;
	assert_eq!(
		email["from"],
		json!([{"name": "mARIA lOPEZ", "email": "maria.lopez@example.org"}])
	);
	assert_eq!(
		email["to"],
		json!([
			{"name": "Rios, Marta", "email": "marta.rios@example.org"},
			{"name": "Pedro gOmez", "email": "pedro.gomez@example.net"}])
	);
	assert_eq!(
		email["cc"],
		json!([
			{"name": "JUAN carlos PEREZ", "email": "jc.perez@example.com"},
			{"name": "LAURA de la Fuente", "email": "laura.fuente@example.org"},
			{"name": null, "email": "sofia.mora@example.net"}])
	);
	assert_eq!(email["subject"], "Re: Presupuesto");
}

#[tokio::test]
async fn the_folded_reference_chain_survives_in_the_raw_fields() {
	let (store, stored) = Store::open(&[REPLY]);
	let email = store
		.get(&stored[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let listed = fields(&email);
	let references = values(&listed, "References");
	assert_eq!(references.len(), 1);
	assert_eq!(references[0].split_whitespace().collect::<Vec<_>>(), ids());
	assert_eq!(values(&listed, "In-Reply-To"), [" <hilo-7@example.org>"]);
}

/// RFC 8621 section 4.1.2.3 lists `inReplyTo` and `references` among the
/// header-derived properties an Email carries, as message ids without angle
/// brackets (`messageId` too). Today `email_object` builds neither of the
/// first two and leaves the brackets on `messageId`.
#[tokio::test]
#[ignore = "Email/get does not return inReplyTo or references yet"]
async fn email_get_returns_the_thread_properties_as_message_ids() {
	let (store, stored) = Store::open(&[REPLY]);
	let email = store.get(&stored[0], json!({})).await;
	let bare: Vec<String> = ids()
		.iter()
		.map(|id| id.trim_matches(['<', '>']).to_string())
		.collect();
	assert_eq!(email["messageId"], json!(["hilo-8@example.org"]));
	assert_eq!(email["inReplyTo"], json!([bare[6]]));
	assert_eq!(email["references"], json!(bare));
}
