use super::*;

/// A refused add leaves the old DMARC in place: the old value is removed
/// only once the new one is added, so no DELETE is sent.
#[tokio::test]
async fn a_refused_add_leaves_the_old_dmarc_in_place() {
	let existing = vec![serde_json::json!({
		"type": "TXT", "name": "_dmarc", "ttl": 1800, "value": "v=DMARC1; p=none"
	})];
	let (provider, state) = mock(existing).await;
	state.lock().unwrap().refuse_put = true;
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect_err("a refused add is a failure");
	let s = state.lock().unwrap();
	assert!(
		!s.calls.iter().any(|c| c.starts_with("DELETE")),
		"the old DMARC must stay while the add is refused: {:?}",
		s.calls
	);
}

/// A value the zone already holds is never sent again: a republish of the
/// same DMARC sends only reads, so the zone keeps one copy.
#[tokio::test]
async fn an_identical_value_already_held_is_not_added_again() {
	let existing = vec![serde_json::json!({
		"type": "TXT", "name": "_dmarc", "ttl": 3600, "value": "v=DMARC1; p=reject"
	})];
	let (provider, state) = mock(existing).await;
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect("a republish of the held value is Ok");
	let s = state.lock().unwrap();
	assert!(
		s.calls.iter().all(|c| c.starts_with("GET")),
		"no write may be sent for a held value: {:?}",
		s.calls
	);
}

/// A removal refused after the add leaves both values in the zone. The next
/// upsert of the same value finds the new one held, so it adds nothing and
/// removes only the old one.
#[tokio::test]
async fn a_refused_removal_after_the_add_converges_on_the_next_upsert() {
	let existing = vec![serde_json::json!({
		"type": "TXT", "name": "_dmarc", "ttl": 1800, "value": "v=DMARC1; p=none"
	})];
	let (provider, state) = mock(existing).await;
	state.lock().unwrap().refuse_delete = true;
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect_err("a refused removal is a failure");
	state.lock().unwrap().refuse_delete = false;
	state.lock().unwrap().calls.clear();
	provider
		.upsert(
			"example.org",
			txt("_dmarc.example.org", "v=DMARC1; p=reject"),
		)
		.await
		.expect("the next upsert converges");
	let s = state.lock().unwrap();
	let puts = s.calls.iter().filter(|c| c.starts_with("PUT")).count();
	let deletes = s.calls.iter().filter(|c| c.starts_with("DELETE")).count();
	assert_eq!(puts, 0, "the held value is not added twice: {:?}", s.calls);
	assert_eq!(deletes, 1, "only the old value is removed: {:?}", s.calls);
	assert_eq!(s.records.len(), 1, "one DMARC remains: {:?}", s.records);
}
