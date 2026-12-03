use super::{named, tenant};
use crate::tenant_ids::{Assigned, TenantIds};

fn assign(dir: &std::path::Path, names: &[&str]) -> (TenantIds, Assigned) {
	TenantIds::assign(dir, &named(names)).expect("assign")
}

#[test]
fn identifiers_are_the_same_at_the_next_start() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, done) = assign(dir.path(), &["acme", "solo"]);
	assert_eq!(
		done,
		Assigned {
			created: 2,
			retired: 0
		}
	);
	assert_ne!(first.at(0), first.at(1));
	let (second, done) = assign(dir.path(), &["acme", "solo"]);
	assert!(!done.changed(), "a registry in order is not written");
	assert_eq!(first.at(0), second.at(0));
	assert_eq!(first.at(1), second.at(1));
}

#[test]
fn reordering_the_blocks_does_not_change_who_holds_which_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (before, _) = assign(dir.path(), &["acme", "solo"]);
	let (after, done) = assign(dir.path(), &["solo", "acme"]);
	assert!(!done.changed());
	assert_eq!(before.at(0), after.at(1));
	assert_eq!(before.at(1), after.at(0));
}

#[test]
fn a_tenant_that_leaves_is_retired_and_one_that_returns_is_new() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, _) = assign(dir.path(), &["acme", "solo"]);
	let (without, done) = assign(dir.path(), &["solo"]);
	assert_eq!(
		done,
		Assigned {
			created: 0,
			retired: 1
		}
	);
	assert_eq!(
		without.at(0),
		first.at(1),
		"the tenant that stays keeps its identifier"
	);
	let (back, done) = assign(dir.path(), &["acme", "solo"]);
	assert_eq!(
		done,
		Assigned {
			created: 1,
			retired: 0
		}
	);
	assert_ne!(
		back.at(0),
		first.at(0),
		"a tenant that comes back never gets the old identifier"
	);
	assert_eq!(back.at(1), first.at(1));
	let text = std::fs::read_to_string(dir.path().join("tenant-ids.toml")).expect("registry");
	assert!(text.contains("[[tombstone]]"), "{text}");
	assert!(
		text.contains(&first.at(0).to_string()),
		"the retired identifier stays on record"
	);
}

#[test]
fn a_tenant_without_a_name_is_not_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tenants = vec![tenant(None), tenant(Some("acme"))];
	let (ids, done) = TenantIds::assign(dir.path(), &tenants).expect("assign");
	assert_eq!(done.created, 1);
	let text = std::fs::read_to_string(dir.path().join("tenant-ids.toml")).expect("registry");
	assert_eq!(text.matches("[[tenant]]").count(), 1, "{text}");
	assert!(!text.contains(&ids.at(0).to_string()));
}

#[test]
fn nothing_is_written_when_there_is_nothing_to_record() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, done) = TenantIds::assign(dir.path(), &[tenant(None)]).expect("assign");
	assert!(!done.changed());
	assert!(!dir.path().join("tenant-ids.toml").exists());
	assert!(!dir.path().join(".tenant-ids.lock").exists());
}

#[test]
fn the_registry_is_readable_by_its_owner_alone() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	assign(dir.path(), &["acme"]);
	let mode = std::fs::metadata(dir.path().join("tenant-ids.toml"))
		.expect("registry")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_registry_that_cannot_be_parsed_stops_the_pass_and_is_left_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("tenant-ids.toml");
	std::fs::write(
		&path,
		"[[tenant]]\nid = 'not an id'\nname = 'secret-name'\n",
	)
	.expect("write");
	let error = TenantIds::assign(dir.path(), &named(&["acme"])).expect_err("refused");
	assert!(!error.to_string().contains("secret-name"), "{error}");
	assert_eq!(
		std::fs::read_to_string(&path).expect("registry"),
		"[[tenant]]\nid = 'not an id'\nname = 'secret-name'\n"
	);
}

#[test]
fn resolve_reads_the_registry_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let tenants = named(&["acme"]);
	let before = TenantIds::resolve(dir.path(), &tenants);
	assert!(!dir.path().join("tenant-ids.toml").exists());
	let (assigned, _) = TenantIds::assign(dir.path(), &tenants).expect("assign");
	let after = TenantIds::resolve(dir.path(), &tenants);
	assert_eq!(after.at(0), assigned.at(0));
	assert_ne!(
		before.at(0),
		after.at(0),
		"before the server ran, the name only derives one"
	);
}

#[test]
fn a_name_is_found_with_or_without_the_case_it_was_written_in() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (ids, _) = assign(dir.path(), &["Acme"]);
	assert_eq!(
		TenantIds::id_of_name(dir.path(), "Acme").expect("id"),
		ids.at(0)
	);
	assert_eq!(
		TenantIds::id_of_name(dir.path(), "ACME").expect("id"),
		ids.at(0)
	);
	assert_ne!(
		TenantIds::id_of_name(dir.path(), "other").expect("id"),
		ids.at(0)
	);
}
