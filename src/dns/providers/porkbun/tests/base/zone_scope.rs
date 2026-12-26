use super::*;

/// A provider scoped to example.org does not hold a second domain, and it
/// says so without asking Porkbun about it.
#[tokio::test]
async fn has_zone_of_another_domain_is_false_without_a_request() {
	let (provider, state) = mock(serde_json::json!([])).await;
	let held = provider.has_zone("aaa.net").await.expect("has_zone");
	assert!(!held, "a domain outside the scoped zone is not held");
	assert!(
		state.lock().unwrap().calls.is_empty(),
		"no request for aaa.net"
	);
}

#[tokio::test]
async fn has_zone_of_the_scoped_zone_is_true() {
	let (provider, _state) = mock(serde_json::json!([])).await;
	let held = provider.has_zone("example.org").await.expect("has_zone");
	assert!(held);
}
