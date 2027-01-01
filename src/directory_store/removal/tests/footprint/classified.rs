//! The classification [`super`] checks: the stores the removal clears, with the
//! test that shows each, and the files that hold nothing per account.

/// A store the removal clears: where its file is named (empty for what is no
/// file or is not named in a literal), and the test that shows it.
pub(super) struct Cleared {
	/// The file, or what the store is.
	pub(super) store: &'static str,
	/// The folders of `src/` that name the file in a literal.
	pub(super) modules: &'static [&'static str],
	/// The test: its file under `src/`, and its function.
	pub(super) proof: (&'static str, &'static str),
}

/// A store file that holds nothing that belongs to one account, and why.
pub(super) struct Kept {
	pub(super) file: &'static str,
	pub(super) modules: &'static [&'static str],
	pub(super) why: &'static str,
}

pub(super) const CLEARED: &[Cleared] = &[
	Cleared {
		store: ".public-keys.json",
		modules: &["directory_store/public_keys"],
		proof: (
			"directory_store/public_keys/tests.rs",
			"removing_an_account_removes_its_keys",
		),
	},
	Cleared {
		store: "accounts.toml",
		// `mutate_store`, `second_factor` and `set_totp` name the file only in
		// the error they give when it cannot be parsed; they read the same
		// rows the removal clears.
		modules: &[
			"cli/backup",
			"cli/local",
			"directory_store",
			"directory_store/file_watcher",
			"directory_store/mutate_store",
			"directory_store/on_disk",
			"directory_store/second_factor",
			"directory_store/set_totp",
		],
		proof: (
			"directory_store/removal/tests/base.rs",
			"recreating_the_name_starts_from_an_empty_mailbox",
		),
	},
	Cleared {
		store: "second_factor.toml",
		modules: &["directory_store/second_factor"],
		proof: (
			"directory_store/removal/tests/second_factor.rs",
			"removing_an_account_drops_the_records_of_its_second_factor",
		),
	},
	Cleared {
		store: "account-ids.toml",
		modules: &["cli/backup", "db", "directory_store/account_id"],
		proof: (
			"directory_store/removal/tests/oauth.rs",
			"the_identifier_of_a_removed_account_is_retired_in_the_registry",
		),
	},
	Cleared {
		store: "api_keys.toml",
		modules: &[
			"api/api_keys",
			"api/v1",
			"cli/init",
			"directory_store/file_watcher",
		],
		proof: (
			"directory_store/removal/tests/keys.rs",
			"keys_bound_to_a_removed_account_are_retired",
		),
	},
	Cleared {
		store: "app_passwords.toml",
		modules: &[
			"cli/app",
			"directory_store",
			"directory_store/app_passwords",
			"directory_store/file_watcher",
		],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_drops_its_masked_addresses_app_passwords_and_suppressions",
		),
	},
	Cleared {
		store: "app_password_use.json",
		modules: &["directory_store/app_passwords"],
		proof: (
			"directory_store/app_passwords/tests/last_use.rs",
			"removing_the_account_removes_the_last_use_of_its_app_passwords",
		),
	},
	Cleared {
		store: "masked.json",
		modules: &[
			"aliases/edit",
			"cli/backup",
			"directory_store",
			"directory_store/file_watcher",
			"directory_store/masked",
			"domain/state",
		],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_drops_its_masked_addresses_app_passwords_and_suppressions",
		),
	},
	Cleared {
		store: "class-binding-ids.json",
		modules: &["evidence/bindings"],
		proof: (
			"evidence/bindings/tests/identifiers.rs",
			"an_unchanged_binding_keeps_its_identifier_and_a_removed_one_loses_it",
		),
	},
	Cleared {
		store: "class-bindings.json",
		modules: &["evidence/bindings"],
		proof: (
			"directory_store/removal/tests/class.rs",
			"a_recreated_name_does_not_inherit_the_default_class",
		),
	},
	Cleared {
		store: "oauth_refresh.json",
		modules: &["api/oauth"],
		proof: (
			"directory_store/removal/tests/oauth.rs",
			"every_refresh_family_of_a_removed_account_is_deleted_by_name_and_by_identifier",
		),
	},
	Cleared {
		store: "oauth_refresh_ids.json",
		modules: &["api/oauth"],
		proof: (
			"directory_store/removal/tests/oauth.rs",
			"every_refresh_family_of_a_removed_account_is_deleted_by_name_and_by_identifier",
		),
	},
	Cleared {
		store: "policy.json",
		modules: &["evidence/policy", "evidence/service"],
		proof: (
			"directory_store/removal/tests/oauth.rs",
			"the_retention_rules_of_a_removed_account_go_and_the_others_stay",
		),
	},
	Cleared {
		store: ".index.json",
		modules: &["managesieve/store"],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_deletes_its_mailbox_directory",
		),
	},
	Cleared {
		store: ".vacation.json",
		modules: &["storage/vacation_store"],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_deletes_its_mailbox_directory",
		),
	},
	Cleared {
		store: "sent_guard.json",
		modules: &["storage/save_sent"],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_deletes_its_mailbox_directory",
		),
	},
	Cleared {
		store: "accounts/<name>/ (mailbox, ACLs, DAV data)",
		modules: &[],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_deletes_its_mailbox_directory",
		),
	},
	Cleared {
		store: "alarms-sent.json",
		modules: &["webdav/alarms"],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_deletes_its_mailbox_directory",
		),
	},
	Cleared {
		store: "blobs/ (partition and shared pool, on disk or in a bucket)",
		modules: &[],
		proof: (
			"directory_store/removal/tests/blobs.rs",
			"every_blob_of_the_account_goes_and_the_others_stay",
		),
	},
	Cleared {
		store: "remote-usage.json",
		modules: &["storage/blob_usage"],
		proof: (
			"directory_store/removal/tests/blobs.rs",
			"the_usage_ledger_of_a_removed_account_goes_and_the_others_stay",
		),
	},
	Cleared {
		store: "correspondents/",
		modules: &[],
		proof: (
			"directory_store/removal/tests/oauth.rs",
			"the_correspondents_of_a_removed_account_go_and_the_others_stay",
		),
	},
	Cleared {
		store: "suppression/",
		modules: &[],
		proof: (
			"directory_store/removal/tests/base.rs",
			"removing_an_account_drops_its_masked_addresses_app_passwords_and_suppressions",
		),
	},
	Cleared {
		store: "spool/ and undo/",
		modules: &[],
		proof: (
			"directory_store/removal/tests/queue_and_names.rs",
			"discard_removes_only_the_accounts_queued_messages",
		),
	},
	Cleared {
		store: "ban rows (database)",
		modules: &[],
		proof: (
			"directory_store/removal/tests/bans_and_corpus.rs",
			"removing_an_account_clears_its_ban_rows_and_leaves_other_accounts_banned",
		),
	},
	Cleared {
		store: "JMAP push subscriptions (memory)",
		modules: &[],
		proof: (
			"api/jmap/push_subscription/tests/base.rs",
			"a_new_account_with_the_name_of_a_removed_one_finds_none_of_its_subscriptions",
		),
	},
];

pub(super) const KEPT: &[Kept] = &[
	Kept {
		file: "address-aliases.toml",
		modules: &["aliases"],
		why: "routing the operator wrote; the removal leaves it to the operator",
	},
	Kept {
		file: "aliases.json",
		modules: &[
			"aliases",
			"cli/alias",
			"directory_store",
			"directory_store/aliases",
			"directory_store/file_watcher",
		],
		why: "which alias addresses are switched off, by address",
	},
	Kept {
		file: "anchor.json",
		modules: &["evidence"],
		why: "the anchor of the evidence chain",
	},
	Kept {
		file: "clamd-health.json",
		modules: &["antispam/clamd"],
		why: "the health of the scanner",
	},
	Kept {
		file: "clean-stop.json",
		modules: &["evidence/timeref"],
		why: "the evidence clock's mark of a clean stop",
	},
	Kept {
		file: "clock-accepted.json",
		modules: &["evidence/clock_accept"],
		why: "the clock check the operator accepted",
	},
	Kept {
		file: "db-upgrade.json",
		modules: &["cli/db_upgrade"],
		why: "the record of a database upgrade in progress: its versions, dump and compose file",
	},
	Kept {
		file: "deliverability-test.json",
		modules: &["cli/deliverability"],
		why: "the guard of the deliverability test",
	},
	Kept {
		file: "dkim-rotation.json",
		modules: &["dkim/rotate"],
		why: "the state of a DKIM key rotation, per domain",
	},
	Kept {
		file: "dkim-split.json",
		modules: &["dkim/split_state"],
		why: "the state of a DKIM key split, per domain",
	},
	Kept {
		file: "dns01-pending.json",
		modules: &["acme/challenge"],
		why: "the pending ACME dns-01 challenges",
	},
	Kept {
		file: "dnsbl-health.json",
		modules: &["dnsbl/health"],
		why: "the state of the configured blocklists; it names no account",
	},
	Kept {
		file: "domains.toml",
		modules: &["domain/state"],
		why: "the hosted domains",
	},
	Kept {
		file: "init-draft.json",
		modules: &["cli/init"],
		why: "the answers of an interrupted `epistle init`",
	},
	Kept {
		file: "journal.json",
		modules: &["cli/rotate"],
		why: "transient: the journal of a `rotate` run, removed when it ends",
	},
	Kept {
		file: "last-run.json",
		modules: &["cli/rotate"],
		why: "the summary of the last `rotate` run",
	},
	Kept {
		file: "manifest.json",
		modules: &["evidence/bundle"],
		why: "the manifest of an evidence bundle, written per export",
	},
	Kept {
		file: "oauth_revocations.json",
		modules: &["api/oauth", "smtp/directory"],
		why: "hashes of revoked token ids with their expiry; a revocation only denies, and it must outlive the account it was issued for, so a token issued before the removal is never accepted for an account created later under the same name; entries leave by their own expiry, when the next revocation is written",
	},
	Kept {
		file: "own-ip-blocklist.json",
		modules: &["dnsbl"],
		why: "the state of the check of the server's own address",
	},
	Kept {
		file: "tenant-ids.toml",
		modules: &["tenant_ids"],
		why: "the registry of the identifiers of tenants: it belongs to the tenants, not to an account",
	},
	Kept {
		file: "account-ids-external.toml",
		modules: &["directory_store/account_id"],
		why: "the identifiers of the accounts of the SQL and LDAP directories: the directory owns those names, and a name that leaves it is retired by the next load, not by a removal",
	},
	Kept {
		file: "rekey-journal.json",
		modules: &["storage/rekey"],
		why: "transient: the journal of a re-encryption, removed when it ends",
	},
	Kept {
		file: "rotation.json",
		modules: &["dkim/domain_keys", "dkim/domain_rotate"],
		why: "the state of a DKIM key rotation, per domain",
	},
	Kept {
		file: "secrets.json",
		modules: &["cli/rotate"],
		why: "the secrets of a `rotate` run",
	},
	Kept {
		file: "state.json",
		modules: &["dns/tlsa"],
		why: "the state of the TLSA records, per domain",
	},
	Kept {
		file: "status.json",
		modules: &["evidence", "evidence/tasks"],
		why: "the status of the evidence tasks",
	},
	Kept {
		file: "timestamp-state.json",
		modules: &["evidence/tsa"],
		why: "the state of the timestamp authority",
	},
	Kept {
		file: "timestamp.json",
		modules: &["evidence/tsa"],
		why: "the settings of the timestamp authority",
	},
	Kept {
		file: "updates.json",
		modules: &["updates"],
		why: "the last release list seen; it names no account",
	},
	Kept {
		file: "warmup-state.json",
		modules: &["queue/warmup"],
		why: "daily history of the warm-up; it names accounts with bad replies and grants nothing",
	},
	Kept {
		file: "warmup.json",
		modules: &["queue/warmup"],
		why: "the warm-up settings",
	},
	Kept {
		file: "mail.toml",
		modules: &["cli/init", "cli/local", "cli/status"],
		why: "the operator's configuration file, not a store",
	},
	Kept {
		file: "config.toml",
		modules: &["cli/backup", "migrate/stalwart"],
		why: "operator configuration named by the backup and by a migration fixture",
	},
	Kept {
		file: "fuzz.toml",
		modules: &["fuzzing"],
		why: "the configuration of the fuzz targets",
	},
	Kept {
		file: "queue.toml",
		modules: &["cli/backup"],
		why: "named only by the restore's check that the directory is empty",
	},
	Kept {
		file: "bayes.json",
		modules: &["cli/backup"],
		why: "named only by the restore's check that the directory is empty",
	},
];
