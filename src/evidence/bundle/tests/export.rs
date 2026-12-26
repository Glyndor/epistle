//! What an export does when something it was asked for is not there.

use super::base::kept_stamped_at;
use super::*;
use crate::evidence::audit::tests::base::{DAY, Fixture};
use crate::evidence::chain::Chain;
use crate::evidence::day::Day;
use crate::evidence::record::Entry;
use crate::evidence::test_support::{accepted, at};

fn export_kept(
	kept: &super::base::Kept,
) -> Result<(Exported, std::path::PathBuf, tempfile::TempDir), BundleError> {
	let out = tempfile::tempdir().expect("tempdir");
	let bundle = out.path().join("bundle");
	let selector = super::base::of_message("<kept@example.org>");
	let done = super::super::export(
		kept.dir.path(),
		&kept.crypto,
		&selector,
		&bundle,
		at(DAY + 3, 12),
	)?;
	Ok((done, bundle, out))
}

fn stored(kept: &super::base::Kept) -> std::path::PathBuf {
	kept.dir
		.path()
		.join("messages")
		.join(Day(DAY).name())
		.join("30")
		.join(format!("{}.eml", kept.id))
}

#[test]
fn a_message_kept_under_the_next_day_by_a_clock_across_midnight_is_found() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	let next = kept
		.dir
		.path()
		.join("messages")
		.join(Day(DAY + 1).name())
		.join("30");
	std::fs::create_dir_all(&next).expect("dir");
	std::fs::rename(stored(&kept), next.join(format!("{}.eml", kept.id))).expect("move");
	let (_done, bundle, _out) = export_kept(&kept).expect("export");
	assert!(
		bundle
			.join("messages")
			.join(format!("{}.eml", kept.id))
			.exists()
	);
}

#[test]
fn a_kept_message_that_is_gone_stops_the_export_instead_of_leaving_it_out() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	std::fs::remove_file(stored(&kept)).expect("remove");
	let error = export_kept(&kept).expect_err("a bundle without the message it says it keeps");
	assert_eq!(
		error.to_string(),
		format!(
			"the message {} is recorded as kept and is not in the evidence directory",
			kept.id
		)
	);
}

#[test]
fn nothing_is_said_of_a_message_whose_day_is_not_sealed() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	let paths = crate::evidence::checkpoint::files(kept.dir.path(), Day(DAY));
	for path in [&paths.json, &paths.sig, &paths.tsr] {
		std::fs::remove_file(path).expect("remove");
	}
	let (done, bundle, _out) = export_kept(&kept).expect("export");
	assert_eq!(done.unsealed, vec![Day(DAY)]);
	assert!(done.messages.is_empty(), "{:?}", done.messages);
	assert!(
		!bundle
			.join("messages")
			.join(format!("{}.eml", kept.id))
			.exists(),
		"a message of a day nothing in the bundle covers"
	);
	let readme = std::fs::read_to_string(bundle.join("README.md")).expect("readme");
	assert!(
		!readme.contains(&kept.id.to_string()),
		"the README names it"
	);
}

#[test]
fn a_day_altered_after_it_was_sealed_is_not_exported() {
	use crate::evidence::audit::tests::base::Fixture;
	use crate::evidence::chain::Chain;
	let fixture = Fixture::new();
	let path = Chain::open(fixture.root())
		.expect("chain")
		.day_file(Day(DAY + 1));
	let edited = std::fs::read_to_string(&path)
		.expect("read")
		.replacen("student1", "student9", 1);
	std::fs::write(&path, edited).expect("write");
	let out = tempfile::tempdir().expect("tempdir");
	let refused = super::super::export(
		fixture.root(),
		&crate::storage::MessageCrypto::disabled(),
		&super::base::of_message("<1@example.org>"),
		&out.path().join("bundle"),
		at(DAY + 3, 12),
	)
	.expect_err("an altered day");
	assert_eq!(
		refused.to_string(),
		format!(
			"{}: the records no longer match their checkpoint: run epistle evidence verify",
			Day(DAY + 1).name()
		)
	);
}

#[test]
fn a_kept_message_past_its_own_retention_is_left_out_and_the_bundle_says_so() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	// The sweep removed the bytes once the message's own 30 days had passed.
	std::fs::remove_file(stored(&kept)).expect("the sweep removed it");
	let out = tempfile::tempdir().expect("tempdir");
	let bundle = out.path().join("bundle");
	let done = super::super::export(
		kept.dir.path(),
		&kept.crypto,
		&super::base::of_message("<kept@example.org>"),
		&bundle,
		at(DAY + 31, 12),
	)
	.expect("the export goes on without the message");
	assert_eq!(done.expired, vec![kept.id]);
	assert!(
		!bundle
			.join("messages")
			.join(format!("{}.eml", kept.id))
			.exists()
	);
	let readme = std::fs::read_to_string(bundle.join("README.md")).expect("readme");
	assert!(
		readme.contains("The retention of these kept messages has passed"),
		"{readme}"
	);
	assert!(readme.contains(&kept.id.to_string()), "{readme}");
}

#[test]
fn a_message_id_another_account_also_accepted_exports_only_the_selected_account() {
	let fixture = Fixture::new();
	// Another account submits the same Message-ID, on a day still open.
	let Entry::Accepted(mut other) = accepted(1) else {
		panic!("an acceptance");
	};
	other.account = "other".into();
	other.spool_id = uuid::Uuid::from_u128(99);
	Chain::open(fixture.root())
		.expect("open")
		.append_at(at(DAY + 3, 1), Entry::Accepted(other))
		.expect("append");
	let out = tempfile::tempdir().expect("tempdir");
	let bundle = out.path().join("bundle");
	let done = super::super::export(
		fixture.root(),
		&crate::storage::MessageCrypto::disabled(),
		&super::base::by_id(1),
		&bundle,
		at(DAY + 3, 12),
	)
	.expect("the export of the selected account");
	assert!(!done.messages.is_empty());
	assert!(!done.messages.contains(&uuid::Uuid::from_u128(99)));
	for entry in std::fs::read_dir(bundle.join("records")).expect("records") {
		let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
		assert!(!text.contains("\"other\""), "{text}");
	}
	// A message only one account has is exported as before: <2@> is accepted
	// on the day after <1@>.
	let (_out, bundle) = super::base::exported(&fixture, &super::base::by_id(2));
	assert!(
		bundle
			.join("records")
			.join(format!("{}.jsonl", Day(DAY + 2).name()))
			.exists()
	);
}

#[test]
fn a_kept_message_past_its_own_retention_is_exported_while_its_bytes_remain() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	let out = tempfile::tempdir().expect("tempdir");
	let bundle = out.path().join("bundle");
	let done = super::super::export(
		kept.dir.path(),
		&kept.crypto,
		&super::base::of_message("<kept@example.org>"),
		&bundle,
		at(DAY + 31, 12),
	)
	.expect("export");
	assert!(done.expired.is_empty(), "{:?}", done.expired);
	assert!(
		bundle
			.join("messages")
			.join(format!("{}.eml", kept.id))
			.exists()
	);
}

#[test]
fn a_kept_message_gone_on_the_day_its_retention_ends_is_refused_not_expired() {
	let kept = kept_stamped_at(false, at(DAY + 1, 1));
	std::fs::remove_file(stored(&kept)).expect("remove");
	// Day DAY + 30 is the last day of the message's own retention: the sweep
	// removes its bytes only when that day has passed.
	let out = tempfile::tempdir().expect("tempdir");
	let refused = super::super::export(
		kept.dir.path(),
		&kept.crypto,
		&super::base::of_message("<kept@example.org>"),
		&out.path().join("bundle"),
		at(DAY + 30, 12),
	)
	.expect_err("the bytes may still be due");
	assert_eq!(
		refused.to_string(),
		format!(
			"the message {} is recorded as kept and is not in the evidence directory",
			kept.id
		)
	);
}

#[test]
fn a_message_id_accepted_only_outside_the_range_is_not_exported() {
	let fixture = Fixture::new();
	// <1@> is accepted by the fixture on DAY+1; accept it again on DAY+3. The
	// range below is DAY+2 alone, so neither acceptance is in it.
	let Entry::Accepted(mut again) = accepted(1) else {
		panic!("an acceptance");
	};
	again.spool_id = uuid::Uuid::from_u128(98);
	Chain::open(fixture.root())
		.expect("open")
		.append_at(at(DAY + 3, 1), Entry::Accepted(again))
		.expect("append");
	let out = tempfile::tempdir().expect("tempdir");
	let selector = Selector::MessageId {
		id: "<1@example.org>".into(),
		account: "notices".into(),
		from: Day(DAY + 2),
		to: Day(DAY + 2),
	};
	let refused = super::super::export(
		fixture.root(),
		&crate::storage::MessageCrypto::disabled(),
		&selector,
		&out.path().join("bundle"),
		at(DAY + 4, 12),
	)
	.expect_err("no evidence in the range");
	assert_eq!(refused.to_string(), "no evidence matches");
}
