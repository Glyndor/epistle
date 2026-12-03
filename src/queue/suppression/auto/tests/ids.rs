//! The tenant scope is kept by identifier: a rename done with the command
//! keeps the list, a new name is a new tenant, the order of the blocks does
//! not matter, and a folder an older release kept under a digest is moved.

use super::*;
use crate::tenant_ids::TenantIds;

pub(super) const NOW: u64 = 1_800_000_000;
pub(super) const TARGET: &str = "gone@remote.example";
pub(super) const OTHER: &str = "other@remote.example";

pub(super) const ACME: &str = "[[tenant]]\nname = 'acme'\ndomains = ['a.example']\n";
pub(super) const SOLO: &str = "[[tenant]]\nname = 'solo'\ndomains = ['c.example']\n";

/// Assign the identifiers of the tenants in `tenants` in `dir`, as `serve`
/// does at start, and give the rules built with them.
pub(super) fn start(dir: &std::path::Path, tenants: &str) -> Rules {
	let text = format!(
		"hostname = 'mail.example.org'\ndata_dir = {dir:?}\ndomains = ['a.example', 'b.example', 'c.example']\n{tenants}"
	);
	let config = crate::config::Config::parse_text(&text, std::path::Path::new("mail.toml"))
		.expect("config");
	let (ids, _) = TenantIds::assign(dir, &config.tenants).expect("assign");
	Rules::with_ids(&config, &ids)
}

pub(super) fn id_of(dir: &std::path::Path, name: &str) -> String {
	TenantIds::id_of_name(dir, name)
		.expect("identifier")
		.to_string()
}

pub(super) fn orphans(list: &SuppressionList) -> PathBuf {
	list.dir.join("tenants").join(ORPHANS)
}

#[test]
fn a_rename_done_with_the_command_keeps_the_list() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let before = start(dir.path(), ACME);
	list.publish_tenants(&before).expect("publish");
	list.record_bounce(&before, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	TenantIds::rename(dir.path(), "acme", "acme-corp", false).expect("rename");
	let after = start(
		dir.path(),
		"[[tenant]]\nname = 'acme-corp'\ndomains = ['a.example']\n",
	);
	list.publish_tenants(&after).expect("publish");
	assert_eq!(list.list_for_tenant("acme-corp"), [TARGET]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(!orphans(&list).exists(), "nothing was retired");
}

#[test]
fn a_new_name_without_the_command_is_a_new_tenant_and_the_old_list_goes_to_orphans() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let before = start(dir.path(), ACME);
	list.publish_tenants(&before).expect("publish");
	list.record_bounce(&before, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	let old = id_of(dir.path(), "acme");
	let after = start(
		dir.path(),
		"[[tenant]]\nname = 'acme-corp'\ndomains = ['a.example']\n",
	);
	list.publish_tenants(&after).expect("publish");
	assert!(list.list_for_tenant("acme-corp").is_empty());
	assert!(!list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(
		orphans(&list).join(old).is_dir(),
		"the old list is kept, under its identifier"
	);
}

#[test]
fn reordering_the_blocks_keeps_each_list_with_its_tenant() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let before = start(dir.path(), &format!("{ACME}{SOLO}"));
	list.publish_tenants(&before).expect("publish");
	list.record_bounce(&before, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	list.record_bounce(&before, "carol@c.example", OTHER, "550", NOW)
		.expect("record");
	let after = start(dir.path(), &format!("{SOLO}{ACME}"));
	list.publish_tenants(&after).expect("publish");
	assert_eq!(list.list_for_tenant("acme"), [TARGET]);
	assert_eq!(list.list_for_tenant("solo"), [OTHER]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(!list.is_blocked("bob@c.example", TARGET, NOW));
	assert!(!orphans(&list).exists(), "nothing was retired");
}

#[test]
fn a_tenant_that_returns_under_the_same_name_starts_with_an_empty_list() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let first = start(dir.path(), ACME);
	list.publish_tenants(&first).expect("publish");
	list.record_bounce(&first, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	let old = id_of(dir.path(), "acme");
	list.publish_tenants(&start(dir.path(), ""))
		.expect("publish");
	let back = start(dir.path(), ACME);
	list.publish_tenants(&back).expect("publish");
	assert_ne!(
		id_of(dir.path(), "acme"),
		old,
		"a returning tenant is a new one"
	);
	assert!(list.list_for_tenant("acme").is_empty());
	assert!(!list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(orphans(&list).join(old).is_dir());
}

#[test]
fn the_map_names_each_domain_by_identifier_and_the_name_is_not_in_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	list.publish_tenants(&start(dir.path(), ACME))
		.expect("publish");
	let map = std::fs::read_to_string(list.dir.join("tenants").join("map")).expect("map");
	assert_eq!(map, format!("a.example\t{}\n", id_of(dir.path(), "acme")));
}

/// Write a marker for `TARGET` in `folder`, as an older release did.
fn old_entry(folder: &std::path::Path) {
	std::fs::create_dir_all(folder).expect("folder");
	std::fs::write(
		folder.join(digest_name(TARGET)),
		format!("{TARGET}\n{NOW}\t550 gone\n"),
	)
	.expect("marker");
}

#[test]
fn a_folder_kept_under_the_digest_of_the_name_moves_to_the_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let tenants = list.dir.join("tenants");
	let old = tenants.join(digest_name("acme"));
	old_entry(&old);
	std::fs::write(tenants.join("map"), "a.example\tacme\n").expect("old map");
	let rules = start(dir.path(), ACME);
	assert!(
		!list.is_blocked("bob@a.example", TARGET, NOW),
		"an old map names no tenant until the server publishes the new one"
	);
	list.publish_tenants(&rules).expect("publish");
	assert!(!old.exists(), "the folder was moved, not copied");
	assert!(tenants.join(id_of(dir.path(), "acme")).is_dir());
	assert_eq!(list.list_for_tenant("acme"), [TARGET]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(!orphans(&list).exists(), "nothing went to orphans");
}

#[test]
fn an_old_folder_next_to_the_identifiers_folder_is_added_to_it_and_goes_to_orphans() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let tenants = list.dir.join("tenants");
	let old = tenants.join(digest_name("acme"));
	old_entry(&old);
	let rules = start(dir.path(), ACME);
	// The identifier's folder is there already: the old one is not put over
	// it; its entries are added to it.
	let new = tenants.join(id_of(dir.path(), "acme"));
	std::fs::create_dir_all(&new).expect("new folder");
	list.publish_tenants(&rules).expect("publish");
	assert!(!old.exists());
	assert!(
		orphans(&list).join(digest_name("acme")).is_dir(),
		"the old folder is kept in orphans"
	);
	assert!(new.is_dir(), "the identifier's folder is kept");
	assert_eq!(list.list_for_tenant("acme"), [TARGET], "the block survived");
}
