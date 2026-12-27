use super::*;

/// A provider holding example.org does not hold aaa.net: a list of its own
/// zone is not a list of another domain.
#[tokio::test]
async fn has_zone_of_another_domain_is_false() {
	let (provider, _state) = mock(serde_json::json!([])).await;
	let held = provider.has_zone("aaa.net").await.expect("has_zone");
	assert!(!held, "aaa.net is not a zone of this provider");
}

/// A provider holding example.org lists nothing of example.com: the name is
/// refused before any request is sent.
#[tokio::test]
async fn a_listing_of_another_zone_is_refused_without_a_request() {
	let (provider, state) = mock(serde_json::json!([])).await;
	let refused = provider.list("example.com").await;
	assert_eq!(
		refused,
		Err(ProviderError::ZoneNotFound("example.com".into()))
	);
	assert!(state.lock().unwrap().auth.is_none(), "no request was sent");
}
