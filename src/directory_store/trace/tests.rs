//! Tests for the trace of a name on disk.

use super::*;
use crate::util::path_component::DigestName;

fn make(data_dir: &Path, relative: &str) {
	let path = data_dir.join(relative);
	std::fs::create_dir_all(&path).expect("dir");
	std::fs::write(path.join("file"), b"x").expect("file");
}

#[test]
fn a_name_with_nothing_on_disk_has_no_trace() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(found(dir.path(), "bob").expect("found").is_empty());
	assert!(refuse_leftover(&dir.path().join("accounts.toml"), "bob").is_ok());
	assert!(purge(dir.path(), "bob").expect("purge").is_empty());
	// Looking must not create the store directories.
	assert!(!dir.path().join("correspondents").exists());
	assert!(!dir.path().join("suppression").exists());
}

#[test]
fn the_four_places_are_found_and_purged_and_nothing_else() {
	let dir = tempfile::tempdir().expect("tempdir");
	let digest = DigestName::of("bob").to_string();
	make(dir.path(), "accounts/bob");
	make(dir.path(), "blobs/accounts/bob");
	make(dir.path(), &format!("correspondents/{digest}"));
	make(dir.path(), &format!("suppression/accounts/{digest}"));
	make(dir.path(), "accounts/bobby");
	make(dir.path(), "blobs/accounts/bobby");
	let expected = [
		"accounts/bob".to_string(),
		"blobs/accounts/bob".to_string(),
		format!("correspondents/{digest}"),
		format!("suppression/accounts/{digest}"),
	];
	assert_eq!(found(dir.path(), "bob").expect("found"), expected);
	assert_eq!(purge(dir.path(), "bob").expect("purge"), expected);
	assert!(found(dir.path(), "bob").expect("found").is_empty());
	assert!(dir.path().join("accounts/bobby/file").exists());
	assert!(dir.path().join("blobs/accounts/bobby/file").exists());
}

#[test]
fn the_error_names_the_trace_and_the_command() {
	let dir = tempfile::tempdir().expect("tempdir");
	make(dir.path(), "accounts/bob");
	let text = refuse_leftover(&dir.path().join("accounts.toml"), "bob")
		.expect_err("trace")
		.to_string();
	assert!(text.contains("accounts/bob"), "{text}");
	assert!(text.contains("another name"), "{text}");
	assert!(text.contains("epistle account purge-trace bob"), "{text}");
}

#[test]
fn a_link_is_removed_and_never_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	std::fs::write(outside.path().join("keep"), b"x").expect("file");
	std::fs::create_dir_all(dir.path().join("accounts")).expect("accounts");
	std::os::unix::fs::symlink(outside.path(), dir.path().join("accounts/bob")).expect("link");
	assert_eq!(purge(dir.path(), "bob").expect("purge"), ["accounts/bob"]);
	assert!(std::fs::symlink_metadata(dir.path().join("accounts/bob")).is_err());
	assert!(outside.path().join("keep").exists());
}

#[test]
fn orphans_are_the_directories_no_one_owns() {
	let dir = tempfile::tempdir().expect("tempdir");
	make(dir.path(), "accounts/alice");
	make(dir.path(), "accounts/zed");
	make(dir.path(), "accounts/mallory");
	std::fs::write(dir.path().join("accounts/stray"), b"x").expect("file");
	let orphans = orphans(dir.path(), |name| name == "alice").expect("orphans");
	assert_eq!(orphans, ["mallory", "zed"]);
}

#[test]
fn orphans_of_a_data_dir_without_accounts_is_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert!(orphans(dir.path(), |_| false).expect("orphans").is_empty());
}

fn app_password(label: &str) -> crate::directory_store::AppPassword {
	crate::directory_store::AppPassword {
		number: 0,
		rotated_from: 0,
		label: label.to_string(),
		hash: "$argon2id$placeholder".to_string(),
		expires_at: None,
		ip_cidr: None,
		save_sent: None,
		account_id: None,
		protocols: None,
		created_at: None,
	}
}

fn api_key(label: &str, account: Option<&str>) -> crate::api::api_keys::ApiKey {
	crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: label.to_string(),
		hash: crate::api::api_keys::sha256_hash(label),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string()],
		domains: Vec::new(),
		account: account.map(str::to_string),
		auto_submitted: false,
		account_id: None,
	}
}

/// An app password and two API keys (one with the name in capitals) bound to
/// `bob`, and one key bound to `carol`.
fn credentials_of_bob(data_dir: &Path) {
	let mut passwords = crate::directory_store::AppPasswordStore::open(data_dir).expect("open");
	passwords.add("bob", app_password("phone")).expect("app");
	passwords.add("carol", app_password("tablet")).expect("app");
	let mut keys = crate::api::api_keys::ApiKeyStore::open(data_dir).expect("keys");
	keys.add(api_key("bob-key", Some("bob"))).expect("key");
	keys.add(api_key("bob-upper", Some("BOB"))).expect("key");
	keys.add(api_key("carol-key", Some("carol"))).expect("key");
	keys.add(api_key("admin", None)).expect("key");
}

#[test]
fn credentials_alone_are_a_trace_and_name_no_secret() {
	let dir = tempfile::tempdir().expect("tempdir");
	credentials_of_bob(dir.path());
	let labels = found(dir.path(), "bob").expect("found");
	assert_eq!(
		labels,
		[
			"1 app password(s) in app_passwords.toml",
			"2 API key(s) bound in api_keys.toml"
		]
	);
	let text = refuse_leftover(&dir.path().join("accounts.toml"), "bob")
		.expect_err("credentials stop the add")
		.to_string();
	assert!(
		!text.contains("argon2id") && !text.contains("sha256"),
		"{text}"
	);
	assert!(found(dir.path(), "dave").expect("found").is_empty());
}

#[test]
fn the_purge_revokes_the_credentials_of_the_name_and_only_those() {
	let dir = tempfile::tempdir().expect("tempdir");
	credentials_of_bob(dir.path());
	make(dir.path(), "accounts/bob");
	let removed = purge(dir.path(), "bob").expect("purge");
	assert_eq!(removed.len(), 3, "{removed:?}");
	assert!(found(dir.path(), "bob").expect("found").is_empty());
	let passwords = crate::directory_store::AppPasswordStore::open(dir.path()).expect("open");
	assert!(passwords.for_account("bob").is_empty());
	assert_eq!(passwords.for_account("carol").len(), 1);
	let keys = crate::api::api_keys::ApiKeyStore::open(dir.path()).expect("keys");
	let left: Vec<&str> = keys.keys().iter().map(|key| key.label.as_str()).collect();
	assert_eq!(left, ["carol-key", "admin"]);
}

#[test]
fn an_unreadable_credential_file_stops_the_check_and_the_purge() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("api_keys.toml"), "not = [valid").expect("write");
	assert!(found(dir.path(), "bob").is_err());
	assert!(refuse_leftover(&dir.path().join("accounts.toml"), "bob").is_err());
	assert!(purge(dir.path(), "bob").is_err());
}

#[test]
fn a_new_account_with_a_purged_name_has_none_of_the_old_secrets() {
	let dir = tempfile::tempdir().expect("tempdir");
	credentials_of_bob(dir.path());
	let store = crate::directory_store::AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	let account = || crate::directory_store::DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["bob@example.org".to_string()],
		password_hash: "$argon2id$stub".to_string(),
		..crate::directory_store::DynamicAccount::default()
	};
	store
		.add(account())
		.expect_err("credentials alone refuse the add");
	purge(dir.path(), "bob").expect("purge");
	store.add(account()).expect("add after purge");
	let passwords = crate::directory_store::AppPasswordStore::open(dir.path()).expect("open");
	assert!(passwords.for_account("bob").is_empty());
	let keys = crate::api::api_keys::ApiKeyStore::open(dir.path()).expect("keys");
	assert!(keys.keys().iter().all(|key| {
		key.account
			.as_deref()
			.is_none_or(|own| !own.eq_ignore_ascii_case("bob"))
	}));
}

#[test]
fn a_link_in_a_digest_directory_is_removed_and_its_target_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let digest = DigestName::of("bob").to_string();
	let other = DigestName::of("carol").to_string();
	for (parent, own) in [
		("correspondents", digest.clone()),
		("suppression/accounts", digest.clone()),
	] {
		let outside = tempfile::tempdir().expect("outside");
		std::fs::write(outside.path().join("keep"), b"x").expect("file");
		make(dir.path(), &format!("{parent}/{other}"));
		let parent_dir = dir.path().join(parent);
		std::fs::create_dir_all(&parent_dir).expect("parent");
		let sibling = parent_dir.join(&other);
		let targets = [sibling.as_path(), parent_dir.as_path(), outside.path()];
		for target in targets {
			let link = parent_dir.join(&own);
			std::os::unix::fs::symlink(target, &link).expect("link");
			purge(dir.path(), "bob").expect("purge");
			assert!(
				std::fs::symlink_metadata(&link).is_err(),
				"{parent}: the link stays"
			);
			assert!(parent_dir.join(&other).join("file").exists(), "{parent}");
			assert!(outside.path().join("keep").exists(), "{parent}");
		}
		let dangling = parent_dir.join(&own);
		std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).expect("link");
		purge(dir.path(), "bob").expect("purge");
		assert!(std::fs::symlink_metadata(&dangling).is_err());
	}
}

#[test]
fn an_external_name_is_purged_by_its_exact_spelling_and_two_digests() {
	let dir = tempfile::tempdir().expect("tempdir");
	for name in ["john.doe", "J_Smith", "a..b", "josé"] {
		let marker = DigestName::of(name).to_string();
		let listed = DigestName::of(&crate::util::address::normalize(name)).to_string();
		make(dir.path(), &format!("accounts/{name}"));
		make(dir.path(), &format!("correspondents/{marker}"));
		make(dir.path(), &format!("suppression/accounts/{listed}"));
		let removed = purge(dir.path(), name).expect("purge");
		assert_eq!(removed.len(), 3, "{name}: {removed:?}");
		assert!(found(dir.path(), name).expect("found").is_empty(), "{name}");
	}
	make(dir.path(), "accounts/J_Smith");
	make(dir.path(), "accounts/j_smith");
	purge(dir.path(), "J_Smith").expect("purge");
	assert!(!dir.path().join("accounts/J_Smith").exists());
	assert!(dir.path().join("accounts/j_smith/file").exists());
}

#[test]
fn the_suppression_digest_is_the_stored_form_of_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	// `É` lowercases to `é` for the suppression list, not for the correspondents.
	let name = "Émile";
	let listed = DigestName::of(&crate::util::address::normalize(name)).to_string();
	make(dir.path(), &format!("suppression/accounts/{listed}"));
	assert_eq!(
		found(dir.path(), name).expect("found"),
		[format!("suppression/accounts/{listed}")]
	);
}

#[test]
fn claims_match_the_names_that_share_the_markers() {
	use super::known::claims;
	let known: BTreeSet<String> = ["Alice", " carol "].iter().map(|n| n.to_string()).collect();
	assert!(claims(&known, "alice"));
	assert!(claims(&known, "carol"));
	assert!(!claims(&known, "bob"));
	assert!(known.contains("Alice"), "the names stay as written");
}

#[test]
fn empty_directories_are_not_a_trace_but_a_file_or_a_link_is() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/bob/new/deep")).expect("empty");
	std::fs::create_dir_all(dir.path().join("blobs/accounts/bob")).expect("empty");
	assert!(found(dir.path(), "bob").expect("found").is_empty());
	assert!(orphans(dir.path(), |_| false).expect("orphans").is_empty());
	assert!(refuse_leftover(&dir.path().join("accounts.toml"), "bob").is_ok());
	std::fs::write(dir.path().join("accounts/bob/new/deep/m"), b"x").expect("file");
	assert_eq!(found(dir.path(), "bob").expect("found"), ["accounts/bob"]);
	std::fs::remove_file(dir.path().join("accounts/bob/new/deep/m")).expect("rm");
	std::os::unix::fs::symlink("nowhere", dir.path().join("blobs/accounts/bob/link"))
		.expect("link");
	assert_eq!(
		found(dir.path(), "bob").expect("found"),
		["blobs/accounts/bob"]
	);
}

/// Two masked addresses of `bob` (the second switched off) and one of
/// `carol`, in `masked.json`.
fn masks_of_bob(data_dir: &Path) {
	let mut store = MaskedAddressStore::open(data_dir).expect("masked");
	store.add("bob", "shop", "example.org", 1).expect("mask");
	let paused = store.add("bob", "news", "example.org", 2).expect("mask");
	store
		.set_enabled("bob", &paused.address, false)
		.expect("pause");
	store.add("carol", "club", "example.org", 3).expect("mask");
}

#[test]
fn masked_addresses_alone_are_a_trace_and_the_purge_deletes_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	masks_of_bob(dir.path());
	assert_eq!(
		found(dir.path(), "bob").expect("found"),
		["2 masked address(es) in masked.json"]
	);
	assert_eq!(
		found(dir.path(), "BOB").expect("found"),
		["2 masked address(es) in masked.json"]
	);
	assert_eq!(found(dir.path(), "carol").expect("found").len(), 1);
	let text = refuse_leftover(&dir.path().join("accounts.toml"), "bob")
		.expect_err("a mask stops the add")
		.to_string();
	assert!(text.contains("masked.json"), "{text}");
	assert_eq!(
		purge(dir.path(), "bob").expect("purge"),
		["2 masked address(es) in masked.json"]
	);
	assert!(found(dir.path(), "bob").expect("found").is_empty());
	let store = MaskedAddressStore::open(dir.path()).expect("masked");
	assert!(store.list_for_account("bob").is_empty());
	assert_eq!(store.list_for_account("carol").len(), 1);
	assert!(store.entries().all(|(_, owner)| owner == "carol") && store.paused().next().is_none());
}

#[test]
fn an_unreadable_masked_file_stops_the_check_and_the_purge() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("masked.json"), "{not json").expect("write");
	assert!(found(dir.path(), "bob").is_err());
	assert!(refuse_leftover(&dir.path().join("accounts.toml"), "bob").is_err());
	assert!(purge(dir.path(), "bob").is_err());
}

#[test]
fn a_new_account_with_a_purged_name_gets_no_mask_of_the_old_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	masks_of_bob(dir.path());
	let store = crate::directory_store::AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	let account = || crate::directory_store::DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["bob@example.org".to_string()],
		password_hash: "$argon2id$stub".to_string(),
		..crate::directory_store::DynamicAccount::default()
	};
	store
		.add(account())
		.expect_err("a mask alone refuses the add");
	purge(dir.path(), "bob").expect("purge");
	store.add(account()).expect("add after purge");
	let masked = MaskedAddressStore::open(dir.path()).expect("masked");
	assert!(masked.list_for_account("bob").is_empty());
	assert_eq!(masked.list_for_account("carol").len(), 1);
}

#[test]
fn the_partition_of_another_account_names_the_identifier_it_records() {
	let dir = tempfile::tempdir().expect("tempdir");
	make(dir.path(), "blobs/accounts/bobtrace");
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	// The partition records the identifier of the account that held the name.
	std::fs::write(
		dir.path().join("blobs/accounts/bobtrace/account.id"),
		format!("{earlier}\n"),
	)
	.expect("marker");

	// The account that holds the name now holds another identifier: the
	// partition names the one it belongs to.
	crate::log_id::set_for_tests("bobtrace", later);
	assert_eq!(
		found(dir.path(), "bobtrace").expect("found"),
		[format!(
			"blobs/accounts/bobtrace (of the account {earlier})"
		)]
	);

	// The account the partition belongs to reads it as its own.
	crate::log_id::set_for_tests("bobtrace", earlier);
	assert_eq!(
		found(dir.path(), "bobtrace").expect("found"),
		["blobs/accounts/bobtrace"]
	);
}

#[test]
fn a_partition_without_a_marker_is_named_as_it_always_was() {
	// A partition written before the identifier was recorded has no marker:
	// it belongs to whoever holds the name, and the label says nothing more.
	let dir = tempfile::tempdir().expect("tempdir");
	make(dir.path(), "blobs/accounts/bobnomarker");
	crate::log_id::set_for_tests("bobnomarker", crate::directory_store::AccountId::new());

	assert_eq!(
		found(dir.path(), "bobnomarker").expect("found"),
		["blobs/accounts/bobnomarker"]
	);
}
