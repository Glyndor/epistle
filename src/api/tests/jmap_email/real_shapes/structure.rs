//! Nested `mixed` / `related` / `alternative` trees, an inline image next to
//! two Word attachments, and a `related` root whose `type` parameter and
//! quoted boundary sit on a tab-folded line.

use super::*;

const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const FIRST: &str = "Informe final (3) (1).docx";
const SECOND: &str = "Anexo datos (v2) (final).docx";
const CID: &str = "image001.png@01DC0002.AB12CD34";

/// The ids of the parts of a body list (`textBody`, `attachments`, ...).
fn part_ids(list: &Value) -> Vec<&str> {
	list.as_array()
		.expect("list")
		.iter()
		.map(|part| part["partId"].as_str().expect("part id"))
		.collect()
}

/// `NESTED` without its two documents: only the inline image is left.
fn without_documents() -> Vec<u8> {
	let text = std::str::from_utf8(NESTED).expect("ascii");
	let cut = text
		.find("--_000_MIXED_\r\nContent-Type: application/vnd")
		.expect("first document");
	format!("{}--_000_MIXED_--\r\n", &text[..cut]).into_bytes()
}

#[tokio::test]
async fn mixed_related_alternative_nesting_keeps_its_shape() {
	let (store, ids) = Store::open(&[NESTED]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["type"]}))
		.await;
	assert_eq!(
		email["bodyStructure"],
		json!({"type": "multipart/mixed", "subParts": [
			{"type": "multipart/related", "subParts": [
				{"type": "multipart/alternative", "subParts": [
					{"type": "text/plain"}, {"type": "text/html"}]},
				{"type": "image/png"}]},
			{"type": DOCX},
			{"type": DOCX}]})
	);
	let lists = store.get(&ids[0], json!({})).await;
	assert_eq!(part_ids(&lists["textBody"]), ["3"]);
	assert_eq!(part_ids(&lists["htmlBody"]), ["4"]);
}

#[tokio::test]
async fn only_the_two_documents_make_has_attachment_true() {
	let (store, ids) = Store::open(&[NESTED]);
	let email = store.get(&ids[0], json!({})).await;
	assert_eq!(email["hasAttachment"], true);
	let listed = email["attachments"].as_array().expect("attachments");
	let real: Vec<&Value> = listed
		.iter()
		.filter(|part| part["disposition"] != "inline")
		.collect();
	let names: Vec<&str> = real
		.iter()
		.map(|part| part["name"].as_str().expect("name"))
		.collect();
	assert_eq!(names, [FIRST, SECOND]);
	for (part, size) in real.iter().zip([42, 50]) {
		assert_eq!(part["type"], DOCX);
		assert_eq!(part["disposition"], "attachment");
		assert_eq!(part["size"], size);
	}
	assert_eq!(part_ids(&email["attachments"]), ["5", "6", "7"]);
}

#[tokio::test]
async fn the_inline_image_is_listed_with_its_content_id_but_is_not_an_attachment() {
	let (store, ids) = Store::open(&[NESTED]);
	let email = store.get(&ids[0], json!({})).await;
	let image = &email["attachments"][0];
	assert_eq!(image["type"], "image/png");
	assert_eq!(image["disposition"], "inline");
	assert_eq!(image["name"], "image001.png");
	assert_eq!(image["cid"], CID);
	let html = store
		.get(&ids[0], json!({"fetchHTMLBodyValues": true}))
		.await;
	let html = html["bodyValues"]["4"]["value"].as_str().expect("html");
	assert!(html.contains(&format!("src=\"cid:{CID}\"")), "{html}");

	let alone = without_documents();
	let (store, ids) = Store::open(&[alone.as_slice()]);
	let email = store.get(&ids[0], json!({})).await;
	assert_eq!(email["hasAttachment"], false);
	assert_eq!(part_ids(&email["attachments"]), ["5"]);
}

#[tokio::test]
async fn a_related_root_with_a_tab_folded_content_type_is_parsed() {
	let (store, ids) = Store::open(&[RELATED]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["type"]}))
		.await;
	assert_eq!(
		email["bodyStructure"],
		json!({"type": "multipart/related", "subParts": [
			{"type": "multipart/alternative", "subParts": [
				{"type": "text/plain"}, {"type": "text/html"}]},
			{"type": "image/png"}]})
	);
	let lists = store.get(&ids[0], json!({})).await;
	assert_eq!(part_ids(&lists["textBody"]), ["2"]);
	assert_eq!(part_ids(&lists["htmlBody"]), ["3"]);
	assert_eq!(lists["hasAttachment"], false);
	assert_eq!(part_ids(&lists["attachments"]), ["4"]);
}

#[tokio::test]
async fn tab_folded_fields_are_listed_with_their_folding() {
	let (store, ids) = Store::open(&[RELATED]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let listed = fields(&email);
	assert_eq!(
		values(&listed, "X-Folded-Note"),
		[" uno\r\n\tdos\r\n\ttres"]
	);
	assert_eq!(
		values(&listed, "Content-Type"),
		[
			" multipart/related;\r\n\ttype=\"multipart/alternative\";\r\n\tboundary=\"_006_RELATED_\"; start=\"<alt.root@example.org>\""
		]
	);
}
