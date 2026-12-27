use super::{MIN_ENTRY_BYTES, tree_cost};

#[test]
fn a_staging_file_is_not_counted_against_the_quota() {
	// A file left by an interrupted write, 1 MiB long, under the account's DAV
	// root: the root alone is what the tree costs.
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().join("accounts/alice/dav");
	std::fs::create_dir_all(&root).expect("dav root");
	std::fs::write(
		root.join(".0190f0a4-staging.dav-staging"),
		vec![0u8; 1 << 20],
	)
	.expect("staging");
	assert_eq!(tree_cost(&root, true), MIN_ENTRY_BYTES);
}
