use super::*;

/// A provider holding example.org does not hold aaa.net: the answer is that
/// the zone is not there, and Spaceship is not asked about it.
#[tokio::test]
async fn has_zone_of_another_domain_is_false_without_a_request() {
	let (provider, state) = mock(Vec::new()).await;
	let held = provider.has_zone("aaa.net").await.expect("has_zone");
	assert!(!held, "aaa.net is not a zone of this provider");
	assert!(
		state.lock().unwrap().calls.is_empty(),
		"no request for aaa.net"
	);
}
