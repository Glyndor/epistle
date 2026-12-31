//! What a key confined to a domain sees of the removal of an account.

use super::*;

/// The lines `token` sees for `account.removed`, after a removal of `alice`
/// made through `path`.
async fn removed_through(path: &str, token: &str) -> Value {
	let world = world(30);
	let _log = scoped(Some(AuditLog::new(&world.data)));
	let (status, body) = request(&world.app, "DELETE", path, Some(TOKEN.as_str())).await;
	assert!(status.is_success(), "{status} {body}");
	let (status, body) = request(
		&world.app,
		"GET",
		"/api/v1/audit?event=account.removed",
		Some(token),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body
}

#[tokio::test]
async fn a_confined_key_sees_the_removal_of_an_account_of_its_domain() {
	for path in [
		"/api/v1/accounts/alice?queue=discard",
		"/scim/v2/Users/alice",
	] {
		let body = removed_through(path, CONFINED).await;
		assert_eq!(names(&body), ["account.removed"], "{path}: {body}");
		assert_eq!(body["events"][0]["domain"], "example.org", "{path}");
		assert!(!body.to_string().contains('@'), "{path}: {body}");
	}
}

#[tokio::test]
async fn a_key_of_another_domain_does_not_see_the_removal() {
	for path in [
		"/api/v1/accounts/alice?queue=discard",
		"/scim/v2/Users/alice",
	] {
		let body = removed_through(path, TENANT).await;
		assert!(names(&body).is_empty(), "{path}: {body}");
	}
}

/// An account with addresses in several domains: its line holds them all, and
/// a confined key sees it only when it reaches every one, as it reaches the
/// account while it exists.
#[tokio::test]
async fn the_removal_of_an_account_of_several_domains_is_for_a_key_that_reaches_all() {
	let world = world(30);
	let log = AuditLog::new(&world.data);
	for (event, domains) in [
		(
			"account.removed",
			json!(["other.example.org", "shared.example.org"]),
		),
		(
			"account.removal_incomplete",
			json!(["example.org", "other.example.org"]),
		),
	] {
		log.append(now_epoch(), event, &[("domain", domains)])
			.expect("append");
	}
	for (query, token, expected) in [
		("", TENANT, &["account.removed"][..]),
		("", CONFINED, &[][..]),
		(
			"?domain=Example.org",
			AUDITOR,
			&["account.removal_incomplete"][..],
		),
		(
			"?domain=other.example.org",
			AUDITOR,
			&["account.removal_incomplete", "account.removed"][..],
		),
	] {
		let path = format!("/api/v1/audit{query}");
		let (status, body) = request(&world.app, "GET", &path, Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		assert_eq!(names(&body), expected, "{token} {query}");
	}
}

/// The domains a cut list no longer names are not known to be in any reach.
#[tokio::test]
async fn a_line_with_a_cut_list_of_domains_is_for_an_unconfined_key() {
	let world = world(30);
	// Every domain the line keeps is one the tenant's key reaches.
	let domains: Vec<&str> = ["other.example.org", "shared.example.org"].repeat(150);
	AuditLog::new(&world.data)
		.append(
			now_epoch(),
			"account.removed",
			&[("domain", json!(domains))],
		)
		.expect("append");
	for (token, expected) in [(TENANT, &[][..]), (AUDITOR, &["account.removed"][..])] {
		let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		assert_eq!(names(&body), expected, "{token}");
	}
}

/// The lines each key sees once `name` is removed, after a line about each of
/// `domains` that it wrote while it existed.
async fn lines_after_removal(world: &World, name: &str, domains: &[&str]) -> [Value; 3] {
	let id = {
		let held = world.state.store().hold_accounts().expect("hold");
		crate::log_id::of(&held.id_of(name).expect("the account has an id"))
	};
	let log = AuditLog::new(&world.data);
	for domain in domains {
		log.append(
			now_epoch(),
			"account.address_added",
			&[("account", json!(id)), ("domain", json!(domain))],
		)
		.expect("append");
	}
	{
		let _log = scoped(Some(AuditLog::new(&world.data)));
		let path = format!("/api/v1/accounts/{name}?queue=discard");
		let (status, body) = request(&world.app, "DELETE", &path, Some(TOKEN.as_str())).await;
		assert!(status.is_success(), "{status} {body}");
	}
	let mut seen = [Value::Null, Value::Null, Value::Null];
	for (body, token) in seen.iter_mut().zip([AUDITOR, CONFINED, TENANT]) {
		let (status, listed) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{listed}");
		*body = listed;
	}
	seen
}

#[tokio::test]
async fn a_removed_account_of_two_tenants_is_for_neither() {
	let world = world(30);
	world
		.state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "carol".to_string(),
			addresses: vec![
				"carol@example.org".to_string(),
				"carol@other.example.org".to_string(),
			],
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			..Default::default()
		})
		.expect("add carol");
	let [all, confined, tenant] =
		lines_after_removal(&world, "carol", &["example.org", "other.example.org"]).await;
	assert_eq!(
		names(&all),
		[
			"account.removed",
			"account.address_added",
			"account.address_added"
		]
	);
	assert!(names(&confined).is_empty(), "{confined}");
	assert!(names(&tenant).is_empty(), "{tenant}");
}

/// On purpose: the lines an account wrote while it existed stop being shown to
/// the key of its domain once it is gone. None of them says every domain the
/// account had; the line of its removal does.
#[tokio::test]
async fn the_earlier_lines_of_a_removed_account_are_for_an_unconfined_key() {
	let world = world(30);
	let [all, confined, tenant] = lines_after_removal(&world, "alice", &["example.org"]).await;
	assert_eq!(names(&all), ["account.removed", "account.address_added"]);
	assert_eq!(names(&confined), ["account.removed"], "{confined}");
	assert!(names(&tenant).is_empty(), "{tenant}");
}

#[tokio::test]
async fn the_removal_of_an_account_stays_with_its_tenant_when_the_name_is_taken_again() {
	let world = world(30);
	AuditLog::new(&world.data)
		.append(
			now_epoch(),
			"account.removed",
			&[
				("account", json!(crate::log_id::legacy("carol"))),
				("domain", json!("example.org")),
			],
		)
		.expect("append");
	let store = world.state.store();
	// No key is bound to this name, so it can be taken again.
	let account = |address: &str| crate::directory_store::DynamicAccount {
		name: "carol".to_string(),
		addresses: vec![address.to_string()],
		password_hash: crate::smtp::auth::tests::base::hash(
			crate::test_support::fixtures::password(),
		),
		..Default::default()
	};
	store.add(account("carol@example.org")).expect("add carol");
	store.remove("carol").expect("remove carol");
	match std::fs::remove_dir_all(world.data.join("accounts").join("carol")) {
		Err(error) if error.kind() != std::io::ErrorKind::NotFound => panic!("purge: {error}"),
		_ => {}
	}
	store
		.add(account("carol@other.example.org"))
		.expect("add carol again");
	for (token, expected) in [(CONFINED, &["account.removed"][..]), (TENANT, &[][..])] {
		let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		assert_eq!(names(&body), expected, "{token}");
	}
}
