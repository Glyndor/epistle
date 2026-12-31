//! The leaves `sweep.rs` does not run, each with what covers it instead.

/// Why the commands that edit the address lists are not run here.
const ACCOUNT_LISTS: &str = "edits the lists of a dynamic account, which the sweep has none of; src/cli/account/rules/tests/mod.rs";
const ALIAS_LISTS: &str = "edits the lists of a multi-target alias, which the sweep has none of; src/cli/alias/tests/rules.rs";

/// Leaves not run here, each with the test that covers it or the reason it
/// cannot run on a bare temporary setup.
pub(crate) const SKIPPED: &[(&str, &str)] = &[
	(
		"backup verify",
		"reads an archive on stdin; src/cli/backup/sealed/tests",
	),
	(
		"account purge-trace",
		"takes the store exclusively and deletes what a removed account left; src/cli/account/purge_trace/tests.rs",
	),
	(
		"account sign-out",
		"needs a server-kept account, which the shared sweep setup does not have; src/cli/tests/account_tests/account_sign_out.rs",
	),
	("account allow-from", ACCOUNT_LISTS),
	("account allow-to", ACCOUNT_LISTS),
	("account deny-from", ACCOUNT_LISTS),
	("account deny-to", ACCOUNT_LISTS),
	("account rules clear", ACCOUNT_LISTS),
	("alias rules allow-from", ALIAS_LISTS),
	("alias rules clear", ALIAS_LISTS),
	("alias rules deny-from", ALIAS_LISTS),
	(
		"storage tenant-ids rename",
		"needs a tenant in mail.toml and the registry of identifiers the server writes at start; src/cli/storage/tenant_ids/tests/mod.rs",
	),
	(
		"deliverability test",
		"sends mail and reads the network's DNS; src/cli/deliverability/tests",
	),
	(
		"ban list",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"ban add",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"ban remove",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"ban allow list",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"ban allow add",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"ban allow remove",
		"needs PostgreSQL; tests/cli/json/cli_json/accounts/ban.rs",
	),
	(
		"learning status",
		"needs PostgreSQL; tests/cli/json/cli_json/delivery/learning.rs",
	),
	(
		"learning enable",
		"needs PostgreSQL; tests/cli/json/cli_json/delivery/learning.rs",
	),
	(
		"learning disable",
		"needs PostgreSQL; tests/cli/json/cli_json/delivery/learning.rs",
	),
	(
		"learning reset",
		"needs PostgreSQL; tests/cli/json/cli_json/delivery/learning.rs",
	),
	(
		"evidence key rotate",
		"refused in the first half hour of a UTC day, so the result depends on the hour; src/cli/evidence/tests/key_rotation.rs",
	),
	("dns provider test", "calls the DNS provider"),
	("webhook test", "posts to the endpoint"),
	("relay test", "connects to the smarthost"),
	("probe", "connects to the server's listeners"),
	("check", "looks up DNS and probes services"),
	("status", "looks up DNS and probes services"),
	("verify-dns", "looks up DNS"),
	("dns-records", "builds records from live DKIM and DNS state"),
	("dns lockdown", "reads the zone through the DNS provider"),
	("dns publish", "reads the zone through the DNS provider"),
	("dkim show", "checks the published records through DNS"),
	("dkim rotate", "tests/cli/json/cli_json/delivery/dkim.rs"),
	("dkim cleanup", "src/cli/dkim/cleanup/tests/base.rs"),
	("dkim split", "src/cli/dkim/split/tests/json.rs"),
	("tls renew", "src/cli/tls/cli/tests/base.rs"),
	("db upgrade", "needs the stack and the database"),
	(
		"stack update",
		"needs the stack; tests/cli/json/cli_json/operator/stack.rs",
	),
	("stack up", "tests/cli/json/cli_json/operator/stack.rs"),
	("stack apply", "tests/cli/json/cli_json/operator/stack.rs"),
	("stack down", "tests/cli/json/cli_json/operator/stack.rs"),
	(
		"stack ps",
		"needs podup output; tests/cli/json/cli_json/operator/stack.rs",
	),
	("stack restart", "tests/cli/json/cli_json/operator/stack.rs"),
	("stack stop", "tests/cli/json/cli_json/operator/stack.rs"),
	("stack start", "tests/cli/json/cli_json/operator/stack.rs"),
	("stack rollback", "replaces the installed binary, as root"),
	(
		"stack certs enable",
		"recreates the stack through podup; src/cli/stack/certs/tests",
	),
	(
		"stack certs disable",
		"recreates the stack through podup; src/cli/stack/certs/tests",
	),
	("init", "tests/cli/json/cli_json/operator/init.rs"),
	(
		"updates check",
		"asks the public release index; src/cli/updates/tests",
	),
	(
		"updates enable",
		"edits [updates] as the other section commands do; src/cli/updates/tests",
	),
	(
		"updates disable",
		"edits [updates] as the other section commands do; src/cli/updates/tests",
	),
	(
		"restore",
		"reads an archive on stdin; src/cli/dispatch/restore/tests/base.rs",
	),
	(
		"import",
		"reads a mailbox stream; tests/cli/json/cli_json/operator/top_level.rs",
	),
	("migrate imap", "needs a remote IMAP server"),
	("migrate mox", "needs a Mox installation"),
	("migrate stalwart", "needs a Stalwart installation"),
	(
		"antispam reputation list",
		"reads the sender tallies from the database, which the sweep does not start; src/cli/antispam/reputation.rs tests the lines it prints",
	),
	(
		"antispam reputation reset",
		"clears the sender tallies in the database, which the sweep does not start; src/cli/antispam/reputation.rs tests the lines it prints",
	),
	(
		"antispam reputation show",
		"reads one sender tally from the database, which the sweep does not start; src/cli/antispam/reputation.rs tests the lines it prints",
	),
	(
		"search off",
		"switches the search index of an account; src/cli/search/tests.rs",
	),
	(
		"search on",
		"switches the search index of an account on; src/cli/search/tests.rs",
	),
	(
		"search rebuild",
		"starts a rebuild job of the search index; src/cli/search/tests.rs",
	),
	(
		"search status",
		"reports the search index of the accounts, and runs in src/cli/command/tests/cases.rs",
	),
];
