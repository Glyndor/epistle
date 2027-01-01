//! What a key confined to a domain sees of an account that exists.

use super::*;

/// An address event names one domain: a key confined to it does not see the
/// event of an account that also has an address elsewhere.
#[tokio::test]
async fn the_domain_of_a_line_does_not_open_an_account_the_key_does_not_reach() {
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
	let carol = {
		let held = world.state.store().hold_accounts().expect("hold");
		crate::log_id::of(&held.id_of("carol").expect("carol has an id"))
	};
	let log = AuditLog::new(&world.data);
	for domain in ["example.org", "other.example.org"] {
		log.append(
			now_epoch(),
			"address.added",
			&[("account", json!(carol)), ("domain", json!(domain))],
		)
		.expect("append");
	}
	for (token, seen) in [(AUDITOR, 2), (CONFINED, 0), (TENANT, 0)] {
		let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		assert_eq!(names(&body).len(), seen, "{token}: {body}");
	}
}
