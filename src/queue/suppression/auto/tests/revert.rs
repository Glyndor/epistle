//! The way back: the lists in the layout the release before the identifiers
//! reads, and forward again.

use super::ids::{ACME, NOW, OTHER, SOLO, TARGET, id_of, orphans, start};
use super::*;
use crate::tenant_ids::{TenantId, TenantIds};

const RENAMED: &str = "[[tenant]]\nname = 'acme-corp'\ndomains = ['a.example']\n";

/// Where the release before the identifiers looks for `address` of the
/// tenant called `name`.
fn old_path(list: &SuppressionList, name: &str, address: &str) -> PathBuf {
	list.dir
		.join("tenants")
		.join(digest_name(name))
		.join(digest_name(address))
}

#[test]
fn the_lists_go_back_to_the_digest_of_the_name_and_forward_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let before = start(dir.path(), &format!("{ACME}{SOLO}"));
	list.publish_tenants(&before).expect("publish");
	list.record_bounce(&before, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	list.record_bounce(&before, "carol@c.example", OTHER, "550", NOW)
		.expect("record");
	// One tenant was renamed with the command: the old release must find it
	// under its current name.
	TenantIds::rename(dir.path(), "acme", "acme-corp", false).expect("rename");
	let ids = (id_of(dir.path(), "acme-corp"), id_of(dir.path(), "solo"));
	list.restore_name_layout().expect("restore");
	assert!(old_path(&list, "acme-corp", TARGET).is_file());
	assert!(old_path(&list, "solo", OTHER).is_file());
	assert!(!list.dir.join("tenants").join(&ids.0).exists());
	assert!(!list.dir.join("tenants").join(&ids.1).exists());
	let map = std::fs::read_to_string(list.dir.join("tenants").join("map")).expect("map");
	assert_eq!(map, "a.example\tacme-corp\nc.example\tsolo\n");
	// Again after a failure halfway: nothing changes.
	list.restore_name_layout().expect("restore again");
	assert!(old_path(&list, "acme-corp", TARGET).is_file());
	// The newer release starts again and the lists are back under identifiers.
	let after = start(dir.path(), &format!("{RENAMED}{SOLO}"));
	list.publish_tenants(&after).expect("publish");
	assert_eq!(list.list_for_tenant("acme-corp"), [TARGET]);
	assert_eq!(list.list_for_tenant("solo"), [OTHER]);
	assert!(list.is_blocked("bob@a.example", TARGET, NOW));
	assert!(!old_path(&list, "acme-corp", TARGET).exists());
	assert!(!orphans(&list).exists(), "nothing was retired");
}

#[test]
fn a_digest_folder_that_exists_is_joined_and_the_identifier_folder_goes_to_orphans() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let rules = start(dir.path(), ACME);
	list.publish_tenants(&rules).expect("publish");
	list.record_bounce(&rules, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	let digest = list.dir.join("tenants").join(digest_name("acme"));
	std::fs::create_dir_all(&digest).expect("digest folder");
	std::fs::write(
		digest.join(digest_name(OTHER)),
		format!("{OTHER}\n{NOW}\t550\n"),
	)
	.expect("marker");
	list.restore_name_layout().expect("restore");
	assert!(old_path(&list, "acme", TARGET).is_file());
	assert!(old_path(&list, "acme", OTHER).is_file());
	assert!(orphans(&list).join(id_of(dir.path(), "acme")).is_dir());
}

#[test]
fn a_map_in_the_old_form_and_no_tenants_are_left_as_they_are() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	list.restore_name_layout().expect("nothing to restore");
	let tenants = list.dir.join("tenants");
	std::fs::create_dir_all(&tenants).expect("tenants");
	std::fs::write(tenants.join("map"), "a.example\tacme\n").expect("map");
	list.restore_name_layout().expect("restore");
	assert_eq!(
		std::fs::read_to_string(tenants.join("map")).expect("map"),
		"a.example\tacme\n"
	);
}

#[test]
fn a_map_naming_an_identifier_the_registry_lacks_stops_the_rollback_untouched() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let rules = start(dir.path(), &format!("{ACME}{SOLO}"));
	list.publish_tenants(&rules).expect("publish");
	list.record_bounce(&rules, "alice@a.example", TARGET, "550", NOW)
		.expect("record");
	let map = list.dir.join("tenants").join("map");
	let text = format!(
		"a.example\t{}\nc.example\t{}\n",
		id_of(dir.path(), "acme"),
		TenantId::new()
	);
	std::fs::write(&map, &text).expect("map");
	let error = list
		.restore_name_layout()
		.expect_err("an identifier nobody holds stops the rollback");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
	assert!(error.to_string().contains("c.example"));
	assert_eq!(std::fs::read_to_string(&map).expect("map"), text);
	let acme = list.dir.join("tenants").join(id_of(dir.path(), "acme"));
	assert!(acme.is_dir(), "no folder was moved");
	assert!(!list.dir.join("tenants").join(digest_name("acme")).exists());
	assert!(!old_path(&list, "acme", TARGET).exists());
}
