//! An Exchange-style header block: more than sixty fields, lowercase names,
//! empty values, 800 to 1000 character values and a two-link ARC chain.

use super::*;

/// The unfolded field names of the header block of `raw`, in order.
fn field_names(raw: &[u8]) -> Vec<String> {
	let text = std::str::from_utf8(raw).expect("ascii");
	let head = text.split("\r\n\r\n").next().expect("header block");
	head.split("\r\n")
		.filter(|line| !line.starts_with([' ', '\t']))
		.map(|line| line.split_once(':').expect("field").0.to_string())
		.collect()
}

#[tokio::test]
async fn an_exchange_block_loads_and_lists_every_field_in_order() {
	let (store, ids) = Store::open(&[EXCHANGE]);
	let email = store.get(&ids[0], json!({})).await;
	assert_eq!(email["subject"], "Cabeceras de Exchange");
	assert_eq!(email["bodyStructure"]["type"], "text/plain");

	let email = store
		.get(&ids[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let names: Vec<String> = fields(&email).into_iter().map(|(name, _)| name).collect();
	let expected = field_names(EXCHANGE);
	assert!(
		expected.len() > 60,
		"the fixture has {} fields",
		expected.len()
	);
	assert_eq!(names, expected);
}

#[tokio::test]
async fn empty_and_lowercase_fields_keep_their_exact_name_and_value() {
	let (store, ids) = Store::open(&[EXCHANGE]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let listed = fields(&email);
	assert_eq!(values(&listed, "X-MS-TNEF-Correlator"), [""]);
	assert_eq!(values(&listed, "msip_labels"), [""]);
	assert_eq!(values(&listed, "thread-topic").len(), 1);
	let foreign = values(&listed, "authentication-results");
	assert_eq!(foreign.len(), 1);
	assert!(
		foreign[0].starts_with(" mx.example.net; dkim=none"),
		"{foreign:?}"
	);
	assert_eq!(values(&listed, "DKIM-Signature").len(), 1);
}

#[tokio::test]
async fn long_folded_values_come_back_whole() {
	let (store, ids) = Store::open(&[EXCHANGE]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let listed = fields(&email);
	for name in [
		"x-ms-exchange-antispam-messagedata-0",
		"x-ms-exchange-crosstenant-fromentityheader",
	] {
		let value = values(&listed, name);
		assert_eq!(value.len(), 1, "{name}");
		let flat = value[0].replace("\r\n\t", "");
		let length = flat.trim().len();
		assert!(
			(800..=1000).contains(&length),
			"{name} has {length} characters"
		);
	}
}

#[tokio::test]
async fn the_two_link_arc_chain_keeps_its_order() {
	let (store, ids) = Store::open(&[EXCHANGE]);
	let email = store
		.get(&ids[0], json!({"bodyProperties": ["partId", "headers"]}))
		.await;
	let listed = fields(&email);
	for name in [
		"ARC-Seal",
		"ARC-Message-Signature",
		"ARC-Authentication-Results",
	] {
		let chain = values(&listed, name);
		assert_eq!(chain.len(), 2, "{name}");
		assert!(
			chain[0].trim_start().starts_with("i=1;"),
			"{name}: {chain:?}"
		);
		assert!(
			chain[1].trim_start().starts_with("i=2;"),
			"{name}: {chain:?}"
		);
	}
}

#[tokio::test]
async fn text_search_reads_an_exchange_message() {
	let (store, ids) = Store::open(&[EXCHANGE, REPLY]);
	assert_eq!(store.text_search("exchange").await, json!([ids[0]]));
}
