//! The label refresh leaves Bunny alone.

use super::*;

#[tokio::test]
async fn the_label_refresh_sends_no_write() {
	let (provider, state) = mock().await;
	state.lock().unwrap().zone_detail = serde_json::json!({ "Id": 42, "Records": [
		{ "Id": 1001, "Type": 3, "Name": "_dmarc", "Value": "v=DMARC1; p=none", "Ttl": 3600,
		  "Comment": "Epistle v0.0.1" }
	] });
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let answer = provider.relabel("example.org", &owned).await;
	assert!(
		matches!(answer, Err(ProviderError::Unsupported)),
		"{answer:?}"
	);
	let calls = state.lock().unwrap().calls.clone();
	assert!(
		calls.iter().all(|call| call.starts_with("GET ")),
		"{calls:?}"
	);
}
