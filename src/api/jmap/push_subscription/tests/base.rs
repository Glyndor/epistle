//! Subscriptions kept under an account name leave with the account.

use super::*;

fn stored(owner: &str, id: &str) -> StoredSubscription {
	StoredSubscription {
		owner: owner.to_string(),
		object: json!({ "id": id }),
	}
}

#[test]
fn a_removed_account_leaves_no_subscriptions_behind() {
	let mut store = vec![
		stored("account:dora", "a"),
		stored("account:Dora", "b"),
		stored("account:erin", "c"),
		stored("key:ops", "d"),
	];
	drop_account_subscriptions(&mut store, "dora");
	let ids: Vec<&str> = store.iter().filter_map(StoredSubscription::id).collect();
	assert_eq!(ids, vec!["c", "d"]);
}

fn dora(state: &ApiState) {
	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "dora".to_string(),
			addresses: vec!["dora@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..Default::default()
		})
		.expect("add dora");
}

fn kept(state: &ApiState) -> Vec<String> {
	state.with_push_subscriptions(|store| {
		store
			.iter()
			.filter_map(|stored| stored.id().map(str::to_string))
			.collect()
	})
}

#[tokio::test]
async fn a_new_account_with_the_name_of_a_removed_one_finds_none_of_its_subscriptions() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = crate::api::tests::base::test_state(dir.path(), 0);
	dora(&state);
	let first = state.store().account_id("dora").expect("identifier");
	state.with_push_subscriptions(|store| {
		store.push(stored(&format!("account:dora:{first}"), "mine"));
		store.push(stored("key:ops", "ops"));
	});

	// The removal the command line runs: the shared one, not the wrapper of
	// the API that forgets the subscriptions by name.
	crate::directory_store::removal::remove_account(
		state.store(),
		state.spool(),
		state.data_dir(),
		"dora",
		crate::directory_store::QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	dora(&state);
	let second = state.store().account_id("dora").expect("identifier");
	assert_ne!(first, second);

	// What the old account left is gone, and nothing else is.
	state.with_push_subscriptions(|store| drop_stale(&state, store));
	assert_eq!(kept(&state), vec!["ops"]);
}

#[test]
fn an_owner_names_its_account_and_the_identifier_it_held() {
	assert_eq!(account_of("account:dora"), Some(("dora", None)));
	assert_eq!(account_of("account:dora:abc"), Some(("dora", Some("abc"))));
	assert_eq!(account_of("key:ops"), None);
	assert_eq!(account_of("token"), None);
}
