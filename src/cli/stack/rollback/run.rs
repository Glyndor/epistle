//! The two halves of `epistle stack rollback`: root swaps the binary, the
//! service account restores the database.

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use super::{KEPT, migrations_in_dump, schema_moved};
use crate::config::Config;

/// The installed binary the rollback replaces.
const INSTALLED: &str = "/usr/bin/epistle";

/// `sudo epistle stack rollback [--to VERSION]`.
pub(in crate::cli) fn run_as_root(
	config_path: &Path,
	to: Option<&str>,
	yes: bool,
	json: bool,
) -> ExitCode {
	match as_root(config_path, to, yes) {
		Ok(summary) => {
			eprintln!("epistle: {summary}");
			if !json {
				return ExitCode::SUCCESS;
			}
			let result = serde_json::json!({
				"result": "done", "action": "rollback", "summary": summary,
			});
			crate::cli::json_out::print(&mut std::io::stdout().lock(), &result)
		}
		Err(Stop::Declined(code)) => code,
		Err(Stop::Failed(error)) => {
			crate::cli::style::error(format_args!("stack rollback failed: {error}"));
			ExitCode::FAILURE
		}
	}
}

/// Why the root half stopped.
enum Stop {
	/// The operator did not confirm; the prompt's exit code.
	Declined(ExitCode),
	/// A step failed.
	Failed(String),
}

impl From<String> for Stop {
	fn from(error: String) -> Self {
		Stop::Failed(error)
	}
}

impl From<&str> for Stop {
	fn from(error: &str) -> Self {
		Stop::Failed(error.to_string())
	}
}

fn as_root(config_path: &Path, to: Option<&str>, yes: bool) -> Result<String, Stop> {
	// SAFETY: geteuid takes no arguments and cannot fail.
	if unsafe { libc::geteuid() } != 0 {
		return Err(
			"it replaces /usr/bin/epistle, so run it as root: sudo epistle stack rollback".into(),
		);
	}
	let config = Config::load(config_path).map_err(|error| Stop::Failed(error.to_string()))?;
	let compose = crate::cli::stack::compose_path(&config.data_dir);
	let user = crate::cli::rootless::lookup_user()
		.map_err(|error| format!("cannot look up glyndor-epistle: {error}"))?
		.ok_or("there is no glyndor-epistle account")?;
	let current = env!("CARGO_PKG_VERSION");
	let store = super::store::Store::open(Path::new(KEPT)).map_err(|error| {
		format!("cannot open {KEPT} ({error}); legacy copies in the service directory are ignored; rollback is unavailable until an upgrade saves a trusted binary")
	})?;
	let (chosen, mut binary) = store.select(current, to)?;
	let version = chosen.trim_start_matches("epistle-").to_string();
	// Before the question and before anything is stopped or replaced: a binary
	// that cannot read mail.toml would be put in place and not start.
	let text = crate::cli::config_edit::ConfigDocument::open(config_path)?.render();
	super::check::refuse_unreadable_config(&version, &text).map_err(Stop::Failed)?;
	// The same, for the evidence: a release that cannot read the records on
	// disk would put in place a chain it declares malformed.
	refuse_incompatible_evidence(&version, &config.data_dir).map_err(Stop::Failed)?;
	// Said before the question, so the answer takes it into account.
	if let Some(warning) = super::app_passwords::restriction_warning(&version, &config.data_dir) {
		crate::cli::style::warn(warning);
	}
	crate::cli::prompt::confirm_destructive(
		&super::action(&version),
		&super::question(current, &version),
		yes,
	)
	.map_err(Stop::Declined)?;
	eprintln!("epistle: rolling back from {current} to {version}");
	let exe =
		std::env::current_exe().map_err(|error| format!("cannot find this binary: {error}"))?;
	// An older binary may not know `serve --role`, so the layout goes back
	// first, with this binary, while it still can.
	if crate::cli::stack::certs::runs_certs(&compose)? {
		eprintln!(
			"epistle: turning the certificates container off first, since {version} may not know it"
		);
		let off = crate::cli::rootless::account_command(&user, &exe)
			.arg("stack")
			.arg("--config")
			.arg(config_path)
			.arg("certs")
			.arg("disable")
			.arg("--yes")
			.status();
		if !off.is_ok_and(|status| status.success()) {
			return Err(Stop::Failed(format!(
				"the certificates container could not be turned off (see above); nothing was \
				 rolled back and {INSTALLED} was not changed"
			)));
		}
	}
	// An older binary may read a sealed value as the secret itself, so every
	// one is written in the clear while this binary still can.
	if !config.sealing.sealed.is_empty() {
		let unsealed = crate::cli::rootless::account_command(&user, &exe)
			.arg("secret")
			.arg("--config")
			.arg(config_path)
			.arg("unseal")
			.status();
		if !unsealed.is_ok_and(|status| status.success()) {
			return Err(Stop::Failed(format!(
				"the sealed secrets could not be written in the clear (see above); nothing was \
				 rolled back and {INSTALLED} was not changed"
			)));
		}
	}
	let database = crate::cli::rootless::account_command(&user, &exe)
		.arg("stack")
		.arg("--config")
		.arg(config_path)
		.arg("rollback-db")
		.stdout(std::process::Stdio::piped())
		.stderr(std::process::Stdio::inherit())
		.output();
	let restored = match &database {
		Ok(output) if output.status.success() => {
			super::restored(&String::from_utf8_lossy(&output.stdout))
		}
		_ => {
			let _ = start_mail(&user, &compose);
			return Err(Stop::Failed(format!(
				"the database step failed (see above); {INSTALLED} was not changed and mail was started again on {current}"
			)));
		}
	};
	if let Err(error) = super::store::install(&mut binary, Path::new(INSTALLED)) {
		let _ = start_mail(&user, &compose);
		return Err(Stop::Failed(format!(
			"cannot put the {version} binary in place ({error}); mail was started again on {current}, \
			 and if the database was restored, run `sudo epistle stack rollback` again"
		)));
	}
	start_mail(&user, &compose)?;
	Ok(super::summary(current, &version, restored))
}

/// `podup start mail` as the account, with the operator's override.
fn start_mail(user: &crate::cli::rootless::ServiceUser, compose: &Path) -> Result<(), String> {
	let podup = crate::cli::stack::build_command("podup", compose, &["start", "mail"]);
	let status = crate::cli::rootless::account_command(user, "podup")
		.args(podup.get_args())
		.stdout(crate::cli::json_out::child_stdout())
		.status()
		.map_err(|error| format!("cannot start mail: {error}"))?;
	if status.success() {
		Ok(())
	} else {
		Err(format!("`podup start mail` exited with {status}"))
	}
}

/// `stack rollback-db`, as the service account: stop mail and, when the
/// schema moved past the dump `stack update` took, restore that dump.
pub(in crate::cli) fn restore_db(config: &Config, compose: &Path, podup: &str) -> ExitCode {
	match restore(config, compose, podup) {
		Ok(line) => {
			eprintln!("epistle: {line}");
			ExitCode::SUCCESS
		}
		Err(error) => {
			crate::cli::style::error(error);
			ExitCode::FAILURE
		}
	}
}

/// `api_keys.toml` written so that 0.14.0 gives no key more than it holds.
fn prepare_api_keys(data_dir: &Path) -> Result<(), String> {
	let mut store = crate::api::ApiKeyStore::open(data_dir)
		.map_err(|error| format!("cannot prepare API keys for rollback: {error}"))?;
	store
		.prepare_for_v014()
		.map(drop)
		.map_err(|error| format!("cannot prepare API keys for rollback: {error}"))
}

/// The suppression lists of the tenants in the layout 0.14.0 reads: by the
/// digest of the tenant's name, not by identifier. 0.14.0 finds nothing under
/// an identifier and would move that folder away, which stops the blocks.
fn prepare_suppression(data_dir: &Path) -> Result<(), String> {
	crate::queue::SuppressionList::open(data_dir)
		.and_then(|list| list.restore_name_layout())
		.map_err(|error| format!("cannot prepare the suppression lists for rollback: {error}"))
}

/// The account folders back under the account names, which is all a release
/// before this layout reads.
pub(super) fn prepare_account_folders(data_dir: &Path) -> Result<(), String> {
	prepare_account_folders_within(data_dir, crate::storage::lock::LOCK_WAIT)
}

/// [`prepare_account_folders`] waiting `wait` at most for the lock of each
/// account.
pub(super) fn prepare_account_folders_within(
	data_dir: &Path,
	wait: std::time::Duration,
) -> Result<(), String> {
	use crate::directory_store::account_layout::{give_back_within, left_under_by_id};
	let failed = |error: &dyn std::fmt::Display| {
		format!("cannot prepare the account folders for rollback: {error}")
	};
	let _alone =
		crate::storage::lock::FileLock::store_exclusive(data_dir).map_err(|e| failed(&e))?;
	let given = give_back_within(data_dir, wait);
	// An older release does not read `accounts/by-id`: it is not put in place
	// while the mail of an account is still there.
	let left = left_under_by_id(data_dir).map_err(|e| failed(&e))?;
	if !left.is_empty() {
		let first: Vec<_> = left
			.iter()
			.take(5)
			.map(|name| crate::log_id::account(name))
			.collect();
		let cause = given.err().map_or(String::new(), |e| format!(" ({e})"));
		return Err(failed(&format!(
			"{} account(s) still have mail under accounts/by-id, which the older release does not read; the first: {}{cause}. The older release is not put in place. What was already given back is correct for this release, which moves it under accounts/by-id again at its next start. Run the rollback again",
			left.len(),
			first.join(", "),
		)));
	}
	given.map(drop).map_err(|e| failed(&e))
}

/// The first release that writes the identifier of an account in a record
/// of the evidence log. A release older than this one cannot read such a
/// record: it drops the field, writes the record without it, and finds the
/// line it wrote different from the line on disk, so it declares the
/// record malformed and the chain broken at that record.
const ACCOUNT_ID_SINCE: [u64; 3] = [0, 18, 0];

/// Whether `version` is older than the release that writes the identifier
/// of an account in a record of the evidence log. A version this cannot
/// read is treated as older.
fn predates_account_id(version: &str) -> bool {
	super::numbers(version).is_none_or(|numbers| numbers.as_slice() < ACCOUNT_ID_SINCE.as_slice())
}

/// Refuse a rollback to a release that cannot read the evidence on disk.
///
/// The check reads the chain and writes nothing: the records are not
/// rewritten and the chain keeps the hashes it has. The rollback stops
/// before it stops a service, prepares a file or puts a binary in place.
pub(super) fn refuse_incompatible_evidence(version: &str, data_dir: &Path) -> Result<(), String> {
	if !predates_account_id(version) {
		return Ok(());
	}
	let root = crate::evidence::service::root_of(data_dir);
	let Some(day) = evidence_with_account_id(&root)? else {
		return Ok(());
	};
	Err(format!(
		"the evidence of {day} carries the identifier of an account, which {version} cannot read: \
		 it would declare that chain malformed and block the transactional mail it covers. \
		 Nothing was changed; keep this release, or go back to one that reads the record"
	))
}

/// The day whose records carry the identifier of an account: the newest day
/// that holds one.
fn evidence_with_account_id(
	evidence_root: &Path,
) -> Result<Option<crate::evidence::day::Day>, String> {
	let dir = evidence_root.join(crate::evidence::chain::CHAIN_DIR);
	let entries = match std::fs::read_dir(&dir) {
		Ok(entries) => entries,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(format!("cannot read {}: {error}", dir.display())),
	};
	let mut days: Vec<crate::evidence::day::Day> = Vec::new();
	for entry in entries {
		let entry = entry.map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
		let name = entry.file_name();
		let Some(name) = name.to_str() else {
			continue;
		};
		let Some(day) = name
			.strip_suffix(".jsonl")
			.and_then(crate::evidence::day::Day::parse)
		else {
			continue;
		};
		days.push(day);
	}
	days.sort_unstable_by(|left, right| right.cmp(left));
	for day in days {
		if day_carries_account_id(&dir, day)? {
			return Ok(Some(day));
		}
	}
	Ok(None)
}

/// Whether the records of `day` carry the identifier of an account.
fn day_carries_account_id(dir: &Path, day: crate::evidence::day::Day) -> Result<bool, String> {
	let path = crate::evidence::chain::day_file(dir, day);
	let file = match crate::evidence::chain::open_day(&path) {
		Ok(file) => file,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
	};
	let mut lines = crate::evidence::lines::Lines::new(std::io::BufReader::new(file));
	loop {
		let read = lines
			.next_line()
			.map_err(|error| format!("cannot read {}: {error}", path.display()))?;
		let Some((_, line)) = read else {
			return Ok(false);
		};
		let crate::evidence::lines::Line::Complete(bytes) = line else {
			continue;
		};
		if is_acceptance_with_account_id(bytes) {
			return Ok(true);
		}
	}
}

/// Whether the line is the record of an acceptance that carries the
/// identifier of an account: the field a release before 0.18.0 drops when
/// it reads the record, and then refuses the line as not canonical.
fn is_acceptance_with_account_id(line: &[u8]) -> bool {
	let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
		return false;
	};
	let Some(record) = value.as_object() else {
		return false;
	};
	record.get("kind").and_then(serde_json::Value::as_str) == Some("accepted")
		&& record.contains_key("account_id")
}

pub(super) fn restore(config: &Config, compose: &Path, podup: &str) -> Result<String, String> {
	if crate::cli::stack::run_sequence(podup, compose, &[&["stop", "mail"]]) != ExitCode::SUCCESS {
		return Err("cannot stop mail".into());
	}
	// Before anything else that could end in the old binary being put back: no
	// key may be read there as more than it holds. A failure stops the rollback.
	prepare_api_keys(&config.data_dir)?;
	prepare_suppression(&config.data_dir)?;
	prepare_account_folders(&config.data_dir)?;
	let has_db = crate::cli::regular::read::read(compose)
		.ok()
		.and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
		.is_some_and(|value| value["services"].get("db").is_some());
	let Some(database) = config.database.as_ref().filter(|_| has_db) else {
		return Ok("the stack has no database of its own; nothing to restore".into());
	};
	let version = env!("CARGO_PKG_VERSION");
	let dump = crate::cli::stack::dumps::oldest(&config.data_dir, &format!("pre-{version}-"))
		.ok_or_else(|| {
			format!(
				"there is no dump from before {version} under {}; an older binary may not read \
				 this schema, so nothing was rolled back",
				crate::cli::stack::dumps::dir(&config.data_dir).display()
			)
		})?;
	let mut sql = String::new();
	std::fs::File::open(&dump)
		.map(flate2::read::GzDecoder::new)
		.and_then(|mut decoder| decoder.read_to_string(&mut sql))
		.map_err(|error| format!("cannot read {}: {error}", dump.display()))?;
	let current: std::collections::BTreeSet<i64> =
		crate::cli::db_upgrade::query(compose, "SELECT version FROM _sqlx_migrations ORDER BY 1")?
			.lines()
			.filter_map(|line| line.trim().parse().ok())
			.collect();
	// From here the old binary runs on this database, so an update that is
	// retried later must not reuse this dump: its attempt ends with the rollback.
	if !schema_moved(&migrations_in_dump(&sql), &current) {
		crate::cli::stack::dumps::end_attempt(&config.data_dir)
			.map_err(|error| format!("cannot end the update attempt: {error}"))?;
		return Ok(format!(
			"the schema has not moved past {}; the database is kept as it is",
			dump.display()
		));
	}
	crate::cli::backup::load_dump(database, &config.data_dir, sql.as_bytes())
		.map_err(|error| format!("restoring {} failed: {error}", dump.display()))?;
	crate::cli::stack::dumps::end_attempt(&config.data_dir)
		.map_err(|error| format!("cannot end the update attempt: {error}"))?;
	// The root half reads this line to word its closing message.
	println!("{}", super::RESTORED);
	Ok(format!("the database is back to {}", dump.display()))
}
