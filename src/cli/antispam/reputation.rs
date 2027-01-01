//! `epistle antispam reputation`: the sender reputation tallies kept in
//! PostgreSQL, listed, shown and reset. The running server reads them on
//! every screen, so a reset applies at once. Without `[database]` there are
//! no tallies to show.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde::Serialize;

use crate::antispam::reputation::{self, Entry};
use crate::cli::resource::ResourceError;
use crate::config::Config;

/// `text` without the characters that could move the cursor or reorder what
/// is printed.
fn clean(text: &str) -> String {
	text.chars()
		.filter(|&c| {
			!c.is_control()
				&& !crate::cli::term::is_invisible_format(c)
				&& !crate::util::validation::is_bidi_or_invisible(c)
		})
		.collect()
}

/// What `epistle antispam reputation` does.
#[derive(Debug, Subcommand)]
pub enum ReputationAction {
	/// List the tallies, by scope and value, one page at a time.
	List {
		/// How many to list, from 1 to 500.
		#[arg(
			long,
			default_value_t = 100,
			value_name = "N",
			value_parser = clap::value_parser!(i64).range(1..=reputation::MAX_LIST)
		)]
		limit: i64,
		/// How many to skip.
		#[arg(long, default_value_t = 0, value_name = "N")]
		offset: i64,
	},
	/// Show the tally of one domain, or of one `user@domain` sender of a
	/// shared domain.
	Show {
		/// The domain or the full sender address.
		key: String,
	},
	/// Forget the tally of one domain or sender.
	///
	/// It also clears the hourly cap that its networks held for it.
	Reset {
		/// The domain or the full sender address.
		key: String,
	},
}

#[derive(Serialize)]
struct EntryJson<'a> {
	scope: &'a str,
	value: &'a str,
	ham: i64,
	spam: i64,
	last_seen: String,
}

fn json_of(entry: &Entry) -> EntryJson<'_> {
	EntryJson {
		scope: &entry.scope,
		value: &entry.value,
		ham: entry.ham,
		spam: entry.spam,
		last_seen: crate::clock::rfc3339_or_epoch(entry.last_seen.max(0) as u64),
	}
}

/// One line of text per tally: scope, value, the faded counts and the last
/// write.
fn text_of(entry: &Entry) -> String {
	format!(
		"{}\t{}\tham={}\tspam={}\tlast_seen={}",
		entry.scope,
		clean(&entry.value),
		entry.ham,
		entry.spam,
		crate::clock::rfc3339_or_epoch(entry.last_seen.max(0) as u64)
	)
}

/// Run one reputation action. `(dry_run, json)` is the global mode: a dry
/// run of a reset reports what it would remove and connects to nothing.
pub(super) fn execute(
	path: &Path,
	action: ReputationAction,
	(dry_run, json): (bool, bool),
	out: &mut impl Write,
) -> Result<ExitCode, ResourceError> {
	let config = Config::load(path).map_err(|e| ResourceError::Failure(e.to_string()))?;
	let Some(database) = &config.database else {
		return Err(ResourceError::refused(
			"no [database] is configured: sender reputation is kept in PostgreSQL",
		));
	};
	if let (true, ReputationAction::Reset { key }) = (dry_run, &action) {
		writeln!(
			out,
			"dry run: would remove the tally of {key} and the hourly cap its networks hold for it; nothing was removed."
		)
		.map_err(|e| ResourceError::Failure(e.to_string()))?;
		return Ok(ExitCode::SUCCESS);
	}
	if matches!(action, ReputationAction::Reset { .. })
		&& let Err(code) = crate::cli::trail::install(&config)
	{
		return Ok(code);
	}
	let runtime =
		tokio::runtime::Runtime::new().map_err(|e| ResourceError::Failure(e.to_string()))?;
	let pool = runtime
		.block_on(crate::db::connect(
			&database.url,
			database.tls,
			database.max_connections,
			database.password_file.as_deref(),
		))
		.map_err(|e| ResourceError::Failure(e.to_string()))?;
	let half_life = config.antispam.reputation_half_life_days;
	runtime.block_on(run(&pool, half_life, action, json, out))
}

/// Carry out one action on the pool, writing its answer to `out`.
async fn run(
	pool: &sqlx::PgPool,
	half_life: u32,
	action: ReputationAction,
	json: bool,
	out: &mut impl Write,
) -> Result<ExitCode, ResourceError> {
	let io = |error: std::io::Error| ResourceError::Failure(error.to_string());
	let db = |error: sqlx::Error| ResourceError::Failure(error.to_string());
	match action {
		ReputationAction::List { limit, offset } => {
			let entries = reputation::list(pool, half_life, limit, offset)
				.await
				.map_err(db)?;
			if json {
				let rows: Vec<EntryJson> = entries.iter().map(json_of).collect();
				let text = serde_json::to_string(&rows)
					.map_err(|e| ResourceError::Failure(e.to_string()))?;
				writeln!(out, "{text}").map_err(io)?;
			} else {
				for entry in &entries {
					writeln!(out, "{}", text_of(entry)).map_err(io)?;
				}
				writeln!(out, "{} tallies", entries.len()).map_err(io)?;
			}
			Ok(ExitCode::SUCCESS)
		}
		ReputationAction::Show { key } => {
			let Some(entry) = reputation::show(pool, half_life, &key).await.map_err(db)? else {
				return Err(ResourceError::refused(format!(
					"no reputation is recorded for {key}"
				)));
			};
			if json {
				let text = serde_json::to_string(&json_of(&entry))
					.map_err(|e| ResourceError::Failure(e.to_string()))?;
				writeln!(out, "{text}").map_err(io)?;
			} else {
				writeln!(out, "{}", text_of(&entry)).map_err(io)?;
			}
			Ok(ExitCode::SUCCESS)
		}
		ReputationAction::Reset { key } => {
			let removed = reputation::reset(pool, &key).await.map_err(db)?;
			if !removed.any() {
				writeln!(out, "no reputation was recorded for {key}; nothing removed")
					.map_err(io)?;
			} else {
				crate::api::audit::log_reputation_reset_by_command(&key);
				writeln!(out, "reputation for {key} reset").map_err(io)?;
			}
			Ok(ExitCode::SUCCESS)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_list_limit_outside_its_range_is_refused() {
		use clap::Parser;

		#[derive(Parser)]
		struct Probe {
			#[command(subcommand)]
			action: ReputationAction,
		}
		for refused in ["0", "501"] {
			let Err(error) = Probe::try_parse_from(["probe", "list", "--limit", refused]) else {
				panic!("a limit of {refused} must be refused");
			};
			assert!(error.to_string().contains("1..=500"), "{error}");
		}
		for accepted in ["1", "500"] {
			let probe = Probe::try_parse_from(["probe", "list", "--limit", accepted]);
			assert!(probe.is_ok_and(|probe| matches!(probe.action, ReputationAction::List { .. })));
		}
	}

	#[test]
	fn a_tally_line_names_scope_value_counts_and_the_last_write() {
		let entry = Entry {
			scope: "domain".to_owned(),
			value: "example.org".to_owned(),
			ham: 4,
			spam: 2,
			last_seen: 0,
		};
		let line = text_of(&entry);
		assert!(line.starts_with("domain\texample.org\tham=4\tspam=2\tlast_seen="));
	}

	#[test]
	fn the_json_form_carries_the_same_fields() {
		let entry = Entry {
			scope: "sender".to_owned(),
			value: "news@big.example".to_owned(),
			ham: 0,
			spam: 3,
			last_seen: 0,
		};
		let value = serde_json::to_value(json_of(&entry)).expect("json");
		assert_eq!(value["scope"], "sender");
		assert_eq!(value["value"], "news@big.example");
		assert_eq!(value["spam"], 3);
	}

	#[test]
	fn a_bidi_override_in_a_tally_value_is_not_printed() {
		let entry = Entry {
			scope: "sender".to_owned(),
			value: "bad\u{202E}moc.example".to_owned(),
			ham: 0,
			spam: 3,
			last_seen: 0,
		};
		let line = text_of(&entry);
		assert!(!line.contains('\u{202E}'), "{line:?}");
		assert!(line.starts_with("sender\tbadmoc.example\tham=0\tspam=3\t"));
	}
}
