//! A DKIM key record is one with or without the optional `v=` tag.

use super::zone::{Zone, config, config_with_key};
use crate::dns::verify::{Finding, Plan, verify};
use crate::dns::{Status, check_domain};

const NAME: &str = "ed1._domainkey.example.org";

/// The DKIM finding of `plan` against `zone`.
async fn dkim(plan: &Plan, zone: &Zone) -> Finding {
	verify(plan, zone)
		.await
		.into_iter()
		.flat_map(|report| report.checks)
		.find(|finding| finding.check.kind == "DKIM ed1")
		.expect("DKIM")
}

/// `record` without its `v=` tag.
fn untagged(record: &str) -> String {
	record
		.strip_prefix("v=DKIM1; ")
		.expect("a tagged record")
		.to_string()
}

fn published() -> (tempfile::TempDir, Plan, Zone, String) {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let zone = Zone::published(&plan);
	let record = zone.txt[NAME][0].clone();
	(dir, plan, zone, record)
}

#[tokio::test]
async fn a_key_record_without_the_version_tag_is_ok() {
	let (_dir, plan, mut zone, record) = published();
	zone.txt.insert(NAME.to_string(), vec![untagged(&record)]);
	let finding = dkim(&plan, &zone).await;
	assert_eq!(finding.check.status, Status::Ok, "{finding:?}");
}

#[tokio::test]
async fn a_key_record_without_the_version_tag_and_another_key_is_wrong() {
	let (_dir, plan, mut zone, _) = published();
	let (_, stale) = crate::dkim::generate_key().expect("key");
	zone.txt.insert(NAME.to_string(), vec![untagged(&stale)]);
	let finding = dkim(&plan, &zone).await;
	assert_eq!(finding.check.status, Status::Missing, "{finding:?}");
	assert!(
		finding
			.check
			.detail
			.starts_with("published p= does not match"),
		"{finding:?}"
	);
}

#[tokio::test]
async fn a_key_record_without_the_version_tag_counts_as_a_copy() {
	let (_dir, plan, mut zone, record) = published();
	zone.txt
		.insert(NAME.to_string(), vec![record.clone(), untagged(&record)]);
	let finding = dkim(&plan, &zone).await;
	assert_eq!(finding.check.status, Status::Missing, "{finding:?}");
	assert!(
		finding.check.detail.contains("2 DKIM ed1 records"),
		"{finding:?}"
	);
}

#[tokio::test]
async fn an_untagged_copy_is_counted_when_the_key_cannot_be_read() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config_with_key(dir.path(), "", &dir.path().join("no-such-key.pem"));
	let plan = Plan::of(&config, &config.domains, false).expect("plan");
	let mut zone = Zone::published(&plan);
	zone.txt.insert(
		NAME.to_string(),
		vec![
			"v=DKIM1; k=ed25519; p=AAAA".to_string(),
			"k=ed25519; p=BBBB".to_string(),
		],
	);
	let finding = dkim(&plan, &zone).await;
	assert_eq!(finding.check.status, Status::Missing, "{finding:?}");
	assert!(
		finding.check.detail.contains("2 DKIM ed1 records"),
		"{finding:?}"
	);
}

/// Tag names are case-sensitive, so a record with `P=` holds no key.
#[tokio::test]
async fn a_key_record_with_an_uppercase_p_tag_has_no_key() {
	let (_dir, plan, mut zone, record) = published();
	let uppercase = record.replacen("p=", "P=", 1);
	zone.txt.insert(NAME.to_string(), vec![uppercase]);
	let verified = dkim(&plan, &zone).await.check;
	let selectors = ["ed1".to_string()];
	let status = check_domain("example.org", "mail.example.org", &selectors, &zone)
		.await
		.into_iter()
		.find(|check| check.kind == "DKIM ed1")
		.expect("DKIM");
	for check in [verified, status] {
		assert_eq!(check.status, Status::Missing, "{check:?}");
		assert_eq!(check.detail, "the published record has no p=");
	}
}

/// The detail of the finding when the Ed25519 record is published after
/// `change`; `None` when it is right.
async fn after(change: impl Fn(&str) -> String) -> Option<String> {
	let (_dir, plan, mut zone, record) = published();
	zone.txt.insert(NAME.to_string(), vec![change(&record)]);
	let check = dkim(&plan, &zone).await.check;
	(check.status != Status::Ok).then(|| {
		assert_eq!(check.status, Status::Missing, "{check:?}");
		check.detail
	})
}

/// A record without `k=` is an rsa one, and `K=` is not `k=`.
#[tokio::test]
async fn an_ed25519_key_without_its_key_type_is_wrong() {
	for replacement in ["", "K=ed25519; "] {
		let detail = after(|record| record.replacen("k=ed25519; ", replacement, 1)).await;
		assert_eq!(
			detail.as_deref(),
			Some("the record has no k=ed25519; receivers read it as an rsa key"),
			"{replacement:?}"
		);
	}
}

#[tokio::test]
async fn an_ed25519_key_published_as_rsa_is_wrong() {
	let detail = after(|record| record.replacen("k=ed25519", "k=rsa", 1)).await;
	assert_eq!(
		detail.as_deref(),
		Some("the k= of the record is not ed25519; write k=ed25519")
	);
}

#[tokio::test]
async fn an_rsa_key_is_right_with_and_without_its_key_type() {
	for record in ["v=DKIM1; p=AAAA", "v=DKIM1; k=rsa; p=AAAA"] {
		let (_dir, mut plan, mut zone, _) = published();
		for wanted in plan.domains.iter_mut().flat_map(|d| d.wanted.iter_mut()) {
			if wanted.name == NAME {
				wanted.expected = Some("v=DKIM1; k=rsa; p=AAAA".to_string());
			}
		}
		zone.txt.insert(NAME.to_string(), vec![record.to_string()]);
		let check = dkim(&plan, &zone).await.check;
		assert_eq!(check.status, Status::Ok, "{check:?}");
	}
}

/// White space around `=` and inside the value is not part of the key
/// (RFC 6376 section 3.2).
#[tokio::test]
async fn white_space_in_the_p_tag_is_not_part_of_the_key() {
	let spaced_tag: fn(&str) -> String = |record| record.replacen("p=", "p =", 1);
	let spaced_value: fn(&str) -> String = |record| {
		let (tags, value) = record.split_once("p=").expect("p=");
		let (head, tail) = value.split_at(8);
		format!("{tags}p= {head} \t{tail} ")
	};
	for change in [spaced_tag, spaced_value] {
		let (_dir, plan, mut zone, record) = published();
		zone.txt.insert(NAME.to_string(), vec![change(&record)]);
		let verified = dkim(&plan, &zone).await.check;
		let selectors = ["ed1".to_string()];
		let status = check_domain("example.org", "mail.example.org", &selectors, &zone)
			.await
			.into_iter()
			.find(|check| check.kind == "DKIM ed1")
			.expect("DKIM");
		for check in [verified, status] {
			assert_eq!(check.status, Status::Ok, "{check:?}");
		}
	}
}

/// The selector in service is unknown, so there is nothing to compare with.
#[test]
fn a_rotation_state_that_cannot_be_read_fails_the_plan() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let state = dir.path().join(crate::dkim::rotate::STATE_FILE);
	std::fs::write(state, "not json").expect("write state");
	assert!(Plan::of(&config, &config.domains, false).is_err());
}
