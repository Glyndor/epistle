//! The managed zone a change is written to when the project holds more than
//! one zone of the same name, one of them private (split horizon).

use super::test_support::*;
use super::*;

#[tokio::test]
async fn a_change_goes_to_the_public_zone_when_a_private_one_is_listed_first() {
	let (base, state) = start_mock(Vec::new()).await;
	state.lock().unwrap().managed_zones = Some(serde_json::json!({
		"managedZones": [
			{ "name": "private-example", "dnsName": "example.org.", "visibility": "private" },
			{ "name": "public-example", "dnsName": "example.org.", "visibility": "public" }
		]
	}));
	let provider = provider_for(&base);
	provider
		.upsert("example.org", txt("_dmarc.example.org", "v=DMARC1; p=none"))
		.await
		.expect("upsert");
	let s = state.lock().unwrap();
	assert_eq!(s.change_paths.len(), 1, "{:?}", s.change_paths);
	assert!(
		s.change_paths[0].ends_with("/managedZones/public-example/changes"),
		"{:?}",
		s.change_paths
	);
}

#[tokio::test]
async fn two_public_zones_of_one_name_refuse_the_change() {
	let (base, state) = start_mock(Vec::new()).await;
	state.lock().unwrap().managed_zones = Some(serde_json::json!({
		"managedZones": [
			{ "name": "first-example", "dnsName": "example.org.", "visibility": "public" },
			{ "name": "second-example", "dnsName": "example.org.", "visibility": "public" }
		]
	}));
	let provider = provider_for(&base);
	provider
		.upsert("example.org", txt("_dmarc.example.org", "v=DMARC1; p=none"))
		.await
		.expect_err("two public zones of one name are ambiguous");
	assert!(state.lock().unwrap().change_paths.is_empty());
}

/// A project that holds only private zones of the name has no public zone to
/// write to: the change is refused and nothing is posted, so a split-horizon
/// zone never takes a public record.
#[tokio::test]
async fn a_name_held_only_by_private_zones_refuses_the_change() {
	let (base, state) = start_mock(Vec::new()).await;
	state.lock().unwrap().managed_zones = Some(serde_json::json!({
		"managedZones": [
			{ "name": "private-one", "dnsName": "example.org.", "visibility": "private" },
			{ "name": "private-two", "dnsName": "example.org.", "visibility": "private" }
		]
	}));
	let provider = provider_for(&base);
	let refused = provider
		.upsert("example.org", txt("_dmarc.example.org", "v=DMARC1; p=none"))
		.await;
	assert!(
		matches!(refused, Err(ProviderError::ZoneNotFound(_))),
		"{refused:?}"
	);
	assert!(state.lock().unwrap().change_paths.is_empty());
}
