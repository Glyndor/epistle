//! The reset of a sender reputation tally, a change to the whole server.

use super::*;

#[tokio::test]
async fn a_reputation_reset_is_not_listed_to_a_key_confined_to_its_domain() {
	let world = world(30);
	{
		let _log = scoped(Some(AuditLog::new(&world.data)));
		crate::api::audit::log_reputation_reset("example.org", None, None, "removed");
		crate::api::audit::log_reputation_reset_by_command("News@example.org");
	}

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(AUDITOR)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(names(&body), ["reputation.reset", "reputation.reset"]);
	assert_eq!(body["events"][0]["sender_domain"], "example.org");
	assert_eq!(body["events"][1]["sender_domain"], "example.org");
	assert!(!body.to_string().contains("news@"), "{body}");

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(names(&body).is_empty(), "{body}");
}
