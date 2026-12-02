use super::named;
use crate::tenant_ids::TenantIds;

#[test]
fn a_rename_keeps_the_identifier_and_the_new_name_finds_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, _) = TenantIds::assign(dir.path(), &named(&["acme"])).expect("assign");
	let id = TenantIds::rename(dir.path(), "acme", "acme-corp", false).expect("rename");
	assert_eq!(id, first.at(0));
	let (second, done) = TenantIds::assign(dir.path(), &named(&["acme-corp"])).expect("assign");
	assert!(
		!done.changed(),
		"the renamed tenant is neither new nor retired"
	);
	assert_eq!(second.at(0), first.at(0));
}

#[test]
fn without_a_rename_a_new_name_is_a_new_tenant_and_the_old_one_is_retired() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, _) = TenantIds::assign(dir.path(), &named(&["acme"])).expect("assign");
	let (second, done) = TenantIds::assign(dir.path(), &named(&["acme-corp"])).expect("assign");
	assert_eq!((done.created, done.retired), (1, 1));
	assert_ne!(second.at(0), first.at(0));
}

#[test]
fn a_rename_is_refused_when_the_new_name_already_holds_an_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	TenantIds::assign(dir.path(), &named(&["acme", "solo"])).expect("assign");
	let error = TenantIds::rename(dir.path(), "acme", "solo", false).expect_err("taken");
	assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
fn a_rename_is_refused_for_a_tenant_that_holds_no_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	TenantIds::assign(dir.path(), &named(&["acme"])).expect("assign");
	let error = TenantIds::rename(dir.path(), "ghost", "other", false).expect_err("unknown");
	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn a_retired_tenant_cannot_be_renamed() {
	let dir = tempfile::tempdir().expect("tempdir");
	TenantIds::assign(dir.path(), &named(&["acme", "solo"])).expect("assign");
	TenantIds::assign(dir.path(), &named(&["solo"])).expect("assign");
	let error = TenantIds::rename(dir.path(), "acme", "acme-corp", false).expect_err("retired");
	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn a_dry_run_answers_with_the_identifier_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, _) = TenantIds::assign(dir.path(), &named(&["acme"])).expect("assign");
	let path = dir.path().join("tenant-ids.toml");
	let before = std::fs::read_to_string(&path).expect("registry");
	let id = TenantIds::rename(dir.path(), "acme", "acme-corp", true).expect("dry run");
	assert_eq!(id, first.at(0));
	assert_eq!(std::fs::read_to_string(&path).expect("registry"), before);
}
