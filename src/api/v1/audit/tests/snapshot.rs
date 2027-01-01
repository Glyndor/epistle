//! The listing when another process writes the accounts, or keeps them held.

use super::*;

use crate::directory_store::DynamicAccount;

/// A second store over the same files, as another process has.
fn another_process(data: &std::path::Path) -> AccountStore {
	AccountStore::open(
		data,
		vec!["example.org".to_string(), "other.example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store")
}

/// Add `carol` through `store` and give the pseudonym of her identifier.
fn add_carol(store: &AccountStore) -> String {
	store
		.add(DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			..Default::default()
		})
		.expect("add carol");
	let held = store.hold_accounts().expect("hold");
	crate::log_id::of(&held.id_of("carol").expect("carol has an id"))
}

fn disabled(world: &World, account: &str) {
	AuditLog::new(&world.data)
		.append(
			now_epoch(),
			"account.disabled",
			&[("account", json!(account))],
		)
		.expect("append");
}

#[tokio::test]
async fn an_account_not_yet_reloaded_is_seen_by_the_key_of_its_domain() {
	let world = world(30);
	let carol = add_carol(&another_process(&world.data));
	disabled(&world, &carol);
	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(names(&body), ["account.disabled"], "{body}");
}

#[tokio::test]
async fn the_account_filter_gives_the_lines_of_the_account_that_holds_the_name_now() {
	let world = world(30);
	let first = add_carol(world.state.store());
	let other = another_process(&world.data);
	other.remove("carol").expect("remove carol");
	let second = add_carol(&other);
	assert_ne!(first, second);
	disabled(&world, &second);
	let (status, body) = request(
		&world.app,
		"GET",
		"/api/v1/audit?account=carol",
		Some(AUDITOR),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(names(&body), ["account.disabled"], "{body}");
	assert_eq!(body["events"][0]["account"], json!(second), "{body}");
}

fn listing(
	world: &World,
	places: &Arc<Semaphore>,
) -> impl Future<Output = Result<axum::Json<Value>, crate::api::error::ApiError>> + use<> {
	super::super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		Arc::clone(places),
	)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accounts_held_by_another_writer_answer_busy_within_the_wait() {
	let world = world(30);
	let other = another_process(&world.data);
	let _held = other.hold_accounts().expect("hold");
	let started = std::time::Instant::now();
	let error = listing(&world, &Arc::new(Semaphore::new(1)))
		.await
		.expect_err("busy");
	assert!(started.elapsed() < super::super::LISTING_WAIT * 2);
	let response = axum::response::IntoResponse::into_response(error);
	assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_with_no_place_waits_for_no_account() {
	let world = world(30);
	let other = another_process(&world.data);
	let _held = other.hold_accounts().expect("hold");
	let places = Arc::new(Semaphore::new(1));
	let taken = places.clone().acquire_owned().await.expect("place");
	let error = listing(&world, &places).await.expect_err("busy");
	let response = axum::response::IntoResponse::into_response(error);
	assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
	let body = axum::body::to_bytes(response.into_body(), 4096)
		.await
		.expect("body");
	// The answer for the place, not the one for the accounts.
	let body = String::from_utf8_lossy(&body);
	assert!(body.contains("The audit log is busy"), "{body}");
	// The wait that ran out took no place and gave none.
	assert_eq!(places.available_permits(), 0);
	drop(taken);
	assert_eq!(places.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_cancelled_while_it_waits_for_the_accounts_keeps_its_place() {
	let world = world(30);
	let places = Arc::new(Semaphore::new(1));
	let other = another_process(&world.data);
	let held = other.hold_accounts().expect("hold");
	let call = tokio::spawn(listing(&world, &places));
	tokio::time::sleep(Duration::from_millis(500)).await;
	call.abort();
	let _ = call.await;
	assert_eq!(places.available_permits(), 0);
	drop(held);
	let freed = tokio::time::timeout(super::super::LISTING_WAIT, places.acquire()).await;
	assert!(freed.is_ok(), "the place is given back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_line_appended_after_the_reach_is_left_to_the_next_listing() {
	let world = world(30);
	disabled(&world, &world.alice);
	let key = world.state.data_dir().display().to_string();
	let mut paused = crate::pause::hold("audit_read_after_reach", &key);
	let call = tokio::spawn(super::super::read_page(
		world.state.clone(),
		MatchedAuth {
			token: Some(CONFINED.to_string()),
			..auditor_auth()
		},
		Request::default(),
		Arc::new(Semaphore::new(1)),
	));
	assert!(paused.reached().await, "the listing reached the pause");
	world
		.state
		.store()
		.add_address("alice", "alice@other.example.org")
		.expect("add the address");
	AuditLog::new(&world.data)
		.append(
			now_epoch(),
			"account.address_added",
			&[("account", json!(world.alice))],
		)
		.expect("append");
	drop(paused);
	let page = call.await.expect("joined").expect("listed");
	assert_eq!(names(&page.0), ["account.disabled"], "{}", page.0);
}
