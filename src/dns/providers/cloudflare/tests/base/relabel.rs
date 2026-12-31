//! The epistle label refresh on Cloudflare: which records are written, and
//! with which body.

use super::*;
use crate::dns::provider::RECORD_CHANGED;

fn listed(
	id: &str,
	kind: &str,
	name: &str,
	content: &str,
	comment: Option<&str>,
) -> serde_json::Value {
	let mut record = serde_json::json!({
		"id": id, "type": kind, "name": name, "content": content,
		"ttl": 3600, "tags": [],
	});
	if let Some(comment) = comment {
		record["comment"] = serde_json::json!(comment);
	}
	record
}

fn patches(state: &Shared) -> Vec<serde_json::Value> {
	state
		.lock()
		.unwrap()
		.patches
		.iter()
		.map(|body| serde_json::from_str(body).expect("PATCH body is JSON"))
		.collect()
}

#[tokio::test]
async fn an_owned_record_with_a_person_text_is_labelled_again() {
	let (provider, state) = mock(vec![listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		Some("MAIL"),
	)])
	.await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 1);
	assert_eq!(
		patches(&state),
		vec![serde_json::json!({ "comment": expected_description() })]
	);
	assert!(
		state
			.lock()
			.unwrap()
			.calls
			.contains(&"PATCH /zones/zone123/dns_records/rec1".to_string())
	);
}

#[tokio::test]
async fn a_desired_record_without_a_text_is_labelled() {
	let (provider, state) = mock(vec![listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		None,
	)])
	.await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 1);
	assert_eq!(
		patches(&state),
		vec![serde_json::json!({ "comment": expected_description() })]
	);
}

#[tokio::test]
async fn a_record_that_is_not_epistles_is_untouched_whatever_its_text() {
	let (provider, state) = mock(vec![listed(
		"rec2",
		"TXT",
		"example.org",
		"google-site-verification=abc",
		Some("Google Search Console"),
	)])
	.await;
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 0);
	assert!(patches(&state).is_empty());
}

#[tokio::test]
async fn the_same_name_and_type_with_another_value_is_untouched() {
	let (provider, state) = mock(vec![listed(
		"rec3",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=reject",
		None,
	)])
	.await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert!(patches(&state).is_empty());
}

#[tokio::test]
async fn a_right_label_is_not_written_again() {
	let (provider, state) = mock(vec![listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		Some(expected_description().as_str()),
	)])
	.await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert!(patches(&state).is_empty());
}

#[tokio::test]
async fn a_zone_outside_the_credential_scope_is_refused_without_a_call() {
	let (mut provider, state) = mock(Vec::new()).await;
	provider.secret = ScopedSecret::new("other.example", "test-token");
	let outcome = provider.relabel("example.org", &[]).await;
	assert!(matches!(outcome, Err(ProviderError::Auth)));
	assert!(state.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn an_unlisted_record_with_an_older_label_gets_the_running_one() {
	let (provider, state) = mock(vec![listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		Some("Epistle v0.0.1"),
	)])
	.await;
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 1);
	assert_eq!(
		patches(&state),
		vec![serde_json::json!({ "comment": expected_description() })]
	);
}

#[tokio::test]
async fn an_unlisted_record_with_this_hosts_tag_gets_the_running_label() {
	let mut tagged = listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		Some("MAIL"),
	);
	tagged["tags"] = serde_json::json!(["epistle:mail.example.org"]);
	let foreign = listed(
		"rec2",
		"TXT",
		"example.org",
		"google-site-verification=abc",
		Some("Google Search Console"),
	);
	let (mut provider, state) = mock(vec![tagged, foreign]).await;
	provider.host_tag = Some("epistle:mail.example.org".to_string());
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 1);
	assert_eq!(
		patches(&state),
		vec![serde_json::json!({ "comment": expected_description() })]
	);
}

#[tokio::test]
async fn a_record_that_stops_being_epistles_after_the_listing_is_not_written() {
	let at = |comment| {
		listed(
			"rec1",
			"TXT",
			"_dmarc.example.org",
			"v=DMARC1; p=none",
			Some(comment),
		)
	};
	let (provider, state) = mock(vec![at("Epistle v0.0.1")]).await;
	state.lock().unwrap().read_instead = Some(at("set by hand"));
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 0);
	assert!(patches(&state).is_empty());
	assert!(
		state
			.lock()
			.unwrap()
			.calls
			.contains(&"GET /zones/zone123/dns_records/rec1".to_string())
	);
}

#[tokio::test]
async fn a_value_that_changes_before_the_write_is_retried() {
	let at = |content| {
		listed(
			"rec1",
			"TXT",
			"_dmarc.example.org",
			content,
			Some("Epistle v0.0.1"),
		)
	};
	let (provider, state) = mock(vec![at("v=DMARC1; p=none")]).await;
	state.lock().unwrap().read_instead = Some(at("v=DMARC1; p=reject"));
	let outcome = provider.relabel("example.org", &[]).await;
	assert!(matches!(outcome, Err(ProviderError::Remote(reason)) if reason == RECORD_CHANGED));
	assert!(patches(&state).is_empty());
}

#[tokio::test]
async fn a_record_with_another_hosts_tag_is_untouched() {
	let mut tagged = listed(
		"rec1",
		"TXT",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		Some("MAIL"),
	);
	tagged["tags"] = serde_json::json!(["epistle:mail.other.test"]);
	let (mut provider, state) = mock(vec![tagged]).await;
	provider.host_tag = Some("epistle:mail.example.org".to_string());
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 0);
	assert!(patches(&state).is_empty());
}

#[tokio::test]
async fn two_owned_records_are_each_labelled() {
	let (provider, state) = mock(vec![
		listed(
			"rec1",
			"TXT",
			"_dmarc.example.org",
			"v=DMARC1; p=none",
			None,
		),
		listed("rec2", "TXT", "example.org", "v=spf1 -all", None),
	])
	.await;
	let owned = [
		txt("_dmarc.example.org", "v=DMARC1; p=none"),
		txt("example.org", "v=spf1 -all"),
	];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 2);
	assert_eq!(patches(&state).len(), 2);
}
