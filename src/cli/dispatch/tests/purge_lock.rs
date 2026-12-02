//! `account purge-trace` takes the store exclusively; every other offline
//! writer shares it, as the server does.

use super::*;
use crate::storage::lock::FileLock;
use clap::Parser;

fn parse(args: &[&str], config: &str) -> Cli {
	let mut argv = vec!["epistle"];
	argv.extend(args);
	argv.extend(["--config", config]);
	Cli::try_parse_from(argv).expect("arguments parse")
}

#[test]
fn purge_trace_excludes_the_server_and_every_other_offline_writer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(&data).expect("data dir");
	let config = dir.path().join("mail.toml");
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n",
			data.display().to_string()
		),
	)
	.expect("write config");
	std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	let path = config.to_str().expect("utf8 path");
	let purge = parse(&["account", "purge-trace", "bob"], path);
	let writer = parse(&["account", "list"], path);

	// A running server holds the store shared: the purge does not start.
	let server = FileLock::store_shared(&data).expect("server lease");
	let refused = store_access::guard(&purge.command).expect_err("the server is running");
	assert!(refused.contains("purge-trace"), "{refused}");
	assert!(
		store_access::guard(&writer.command)
			.expect("shared")
			.is_some()
	);
	drop(server);

	// While the purge runs, no other writer and no server can start.
	let held = store_access::guard(&purge.command).expect("exclusive");
	assert!(held.is_some());
	assert!(store_access::guard(&writer.command).is_err());
	assert!(FileLock::store_shared(&data).is_err());
	drop(held);
	assert!(store_access::guard(&writer.command).is_ok());
}
