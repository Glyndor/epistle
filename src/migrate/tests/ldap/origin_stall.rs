//! The list of account names that `status` and `account purge-trace` build
//! gives a silent LDAP directory a short budget and reports it as an error,
//! never as a smaller list.

use super::DEADLINE;
use super::raw::{Script, start};
use std::time::{Duration, Instant};

#[tokio::test]
async fn a_directory_that_never_answers_makes_the_list_an_error_within_the_budget() {
	let (url, _connections, _peer) = start(Script::SilentBind).await;
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(&data).expect("data dir");
	let path = dir.path().join("mail.toml");
	let text = format!(
		"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n\
		 [ldap]\nurl = \"{url}\"\nbind_dn = \"cn=svc\"\nbind_password = \"{}\"\n\
		 base_dn = \"dc=example,dc=org\"\nuser_filter = \"(uid=%s)\"\n\
		 account_attribute = \"uid\"\nmail_attribute = \"mail\"\ntls = false\n",
		data.display().to_string(),
		crate::test_support::fixtures::password()
	);
	std::fs::write(&path, text).expect("write config");
	std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	let config = crate::config::Config::load(&path).expect("config loads");
	let started = Instant::now();
	let result = tokio::time::timeout(
		DEADLINE,
		crate::directory_store::trace::known::names_within(&config, Duration::from_millis(800)),
	)
	.await
	.expect("the list exceeded the deadline");
	let error = result.expect_err("a silent directory is not an empty one");
	assert!(error.contains("LDAP"), "{error}");
	assert!(started.elapsed() < DEADLINE);
}
