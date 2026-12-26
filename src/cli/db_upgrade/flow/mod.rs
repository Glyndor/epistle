//! The steps of `epistle db upgrade`, against a [`Stack`] the tests can fake.
//!
//! The PostgreSQL images from 18 on keep each major's cluster in its own
//! directory of the volume (`PGDATA=/var/lib/postgresql/18/docker` was
//! measured on `postgres:18`). Their entrypoint also refuses to initialise a
//! new major at its default `PGDATA` while another major's cluster sits at
//! `/var/lib/postgresql/*/docker`: `postgres:19rc2` did so beside an 18
//! cluster on 2026-11-13, so with the stock images the move stops at the
//! `db` health check and the old major comes back. The old cluster, the dump
//! and the old image stay while the move can still fail, and go once `mail`
//! is healthy and the `config`, `ports` and `db` checks pass on the new major.

use std::path::{Path, PathBuf};

use super::marker::{self, Marker};
use crate::cli::init::images::major;
use crate::cli::stack::images::{Change, Outcome};

mod leftovers;

/// What the upgrade needs from the stack. The real implementation drives
/// podup; the tests record the calls.
pub(crate) trait Stack {
	/// The current compose file.
	fn compose(&mut self) -> Result<String, String>;
	/// Replace the compose file atomically.
	fn write_compose(&mut self, text: &str) -> Result<(), String>;
	/// Run `podup -f <compose> <args>`.
	fn podup(&mut self, args: &[&str]) -> Result<(), String>;
	/// Wait until `service` reports healthy.
	fn wait_healthy(&mut self, service: &str) -> Result<(), String>;
	/// One line naming every table with its exact row count.
	fn counts(&mut self) -> Result<String, String>;
	/// A plain SQL dump of the database.
	fn dump(&mut self) -> Result<Vec<u8>, String>;
	/// Keep the dump under `data_dir/backups` as `<name>-<timestamp>.sql.gz`.
	fn keep_dump(&mut self, name: &str, sql: &[u8]) -> Result<PathBuf, String>;
	/// Load a dump into the running database, in one transaction.
	fn load(&mut self, sql: &[u8]) -> Result<(), String>;
	/// Where the running server keeps its cluster (`SHOW data_directory`).
	fn data_directory(&mut self) -> Result<String, String>;
	/// The `config`, `ports` and `db` status areas that now fail, with
	/// their detail.
	fn failing_checks(&mut self) -> Vec<(String, String)>;
	/// Remove `path` inside the `db` container: with its tree when `tree`,
	/// otherwise only when it is an empty directory.
	fn remove_in_db(&mut self, path: &str, tree: bool) -> Result<(), String>;
	/// Delete the dump [`Stack::keep_dump`] wrote at `path`.
	fn remove_dump(&mut self, path: &Path) -> Result<(), String>;
	/// Remove the images `change` retired that nothing uses.
	fn discard_images(&mut self, change: &Change) -> Result<Outcome, String>;
	/// The record a move that was cut short left behind, if there is one.
	fn marker(&mut self) -> Result<Option<Marker>, String>;
	/// Write the record, replacing the one before it. The stop signals are
	/// held from the read of a record left behind, or else from the first
	/// write, until [`Stack::end_marker`].
	fn write_marker(&mut self, record: &Marker) -> Result<(), String>;
	/// Remove the record and let the stop signals through again.
	fn end_marker(&mut self) -> Result<(), String>;
	/// Report a step to the operator.
	fn log(&mut self, line: &str);
}

/// Move the stack's database to the major of `target`. Each step and the
/// closing summary go to the operator through [`Stack::log`]; `Err` says
/// what failed and that the old major is running again.
///
/// A record left by a move that was cut short is put back first, and the
/// move starts over. The record is written before mail stops and removed once
/// the restored database has passed its row counts, before mail starts on the
/// new major, or once the old one is back.
pub(crate) fn upgrade(stack: &mut impl Stack, target: &str) -> Result<(), String> {
	if let Some(record) = stack.marker()? {
		put_back_cut_move(stack, &record)?;
	}
	let compose = stack.compose()?;
	let document: serde_json::Value = serde_json::from_str(&compose)
		.map_err(|error| format!("compose.yaml is not the JSON epistle init writes: {error}"))?;
	let running = document["services"]["db"]["image"]
		.as_str()
		.ok_or("compose.yaml has no `db` service; the stack runs without PostgreSQL")?
		.to_string();
	let (Some(from), Some(to)) = (major(&running), major(target)) else {
		return Err(format!(
			"cannot read a PostgreSQL major from {running} or {target}"
		));
	};
	if from == to {
		stack.log(&format!(
			"the stack already runs PostgreSQL {to}; nothing to upgrade"
		));
		return Ok(());
	}
	if from > to {
		return Err(format!(
			"the stack runs PostgreSQL {from} and this release pins {to}; a dump does not go back to an older major"
		));
	}
	let upgraded = compose.replace(&format!("\"{running}\""), &format!("\"{target}\""));
	// Asked of the old server while it runs: the directory a verified move
	// removes is the one it reported, never one derived from its major.
	let old_dir = stack.data_directory()?;
	// Written before mail stops: a run cut from here on leaves the record that
	// the next `db upgrade` puts back, and that serve and stack up refuse on.
	let mut record = Marker {
		version: marker::VERSION,
		from,
		to,
		dump: None,
		compose: compose.clone(),
	};
	stack.write_marker(&record)?;
	stack.log(&format!(
		"moving the database from PostgreSQL {from} to {to}; mail is stopped meanwhile"
	));
	if let Err(error) = stack.podup(&["stop", "mail"]) {
		return Err(unrecord(stack, error));
	}
	let mut swapped = false;
	let result = (|| -> Result<PathBuf, String> {
		// Counted once mail is stopped, so the rows it writes until then are
		// part of the counts the restore has to reproduce.
		let before = stack.counts()?;
		let sql = stack.dump()?;
		let saved = stack.keep_dump(&format!("pre-db-upgrade-{from}-to-{to}"), &sql)?;
		stack.log(&format!("dump kept at {}", saved.display()));
		record.dump = Some(saved.clone());
		stack.write_marker(&record)?;
		stack.podup(&["stop", "db"])?;
		swapped = true;
		stack.write_compose(&upgraded)?;
		stack.podup(&["up", "-d", "db"])?;
		stack.wait_healthy("db")?;
		stack.load(&sql)?;
		let after = stack.counts()?;
		if after != before {
			return Err(format!(
				"the row counts differ after the restore (before: {before}; after: {after})"
			));
		}
		Ok(saved)
	})();
	match result {
		Ok(saved) => {
			// Removed before mail starts: `epistle serve` in the mail container
			// refuses to start while the record is there, and the restored
			// database has just passed its row counts.
			stack.end_marker().map_err(|why| {
				format!(
					"the database runs on PostgreSQL {to} with every table's row count unchanged, but \
					 the upgrade record cannot be removed ({why}), so `epistle serve` and `stack up` \
					 refuse until it is, and mail is not started"
				)
			})?;
			if let Err(error) = stack.podup(&["up", "-d"]) {
				return Err(format!(
					"the database runs on PostgreSQL {to} with every table's row count unchanged and \
					 the upgrade record is removed, but the stack did not start again ({error}); \
					 PostgreSQL {from} was not removed: its cluster stays at {old_dir} in the \
					 epistle-pgdata volume, its image in the storage and the dump at {}",
					saved.display()
				));
			}
			if let Err(why) = verify(stack) {
				return Err(format!(
					"the database runs on PostgreSQL {to} with every table's row count unchanged, \
					 but {why}. The upgrade record is already removed. Nothing of PostgreSQL {from} \
					 was removed: its cluster stays at {old_dir} in the epistle-pgdata volume, its \
					 image in the storage and the dump at {}; `sudo epistle db upgrade` does not put \
					 PostgreSQL {from} back, because the stack already runs PostgreSQL {to}",
					saved.display()
				));
			}
			stack.log(&format!(
				"the database runs on PostgreSQL {to} with every table's row count unchanged, mail \
				 is healthy and config, ports, db pass"
			));
			let change = serde_json::from_str(&upgraded)
				.map(|new| crate::cli::stack::images::change(&document, &new))
				.unwrap_or_default();
			leftovers::discard(stack, from, &old_dir, &saved, &change);
			Ok(())
		}
		Err(error) => {
			let back = (|| -> Result<(), String> {
				if swapped {
					let _ = stack.podup(&["stop", "db"]);
					stack.write_compose(&compose)?;
				}
				stack.podup(&["up", "-d"])
			})();
			match back {
				Ok(()) => Err(unrecord(
					stack,
					format!("{error}; PostgreSQL {from} is running again on its own data"),
				)),
				Err(back) => Err(format!(
					"{error}; putting PostgreSQL {from} back failed too ({back}); its data is untouched \
					 at /var/lib/postgresql/{from}; the upgrade record stays, so `sudo epistle db upgrade` \
					 puts it back again before the move starts over, and `stack up` refuses until then"
				)),
			}
		}
	}
}

/// Remove the record of a move that is over, and return `message`. When the
/// record cannot be removed, the message says so and that the commands which
/// start the stack refuse until it is.
fn unrecord(stack: &mut impl Stack, message: String) -> String {
	match stack.end_marker() {
		Ok(()) => message,
		Err(why) => format!(
			"{message}; the upgrade record cannot be removed ({why}), so `epistle serve` and `stack up` refuse until it is"
		),
	}
}

/// Put back a move that a previous run was cut short in, the way the branch
/// of [`upgrade`] does for a move that failed, so the move that follows starts
/// from the old major. The record goes only once the old major runs again.
fn put_back_cut_move(stack: &mut impl Stack, record: &Marker) -> Result<(), String> {
	let (from, to) = (record.from, record.to);
	stack.log(&format!(
		"a database upgrade from PostgreSQL {from} to {to} was cut short; PostgreSQL {from} is put back and the upgrade starts again"
	));
	if let Some(dump) = &record.dump {
		stack.log(&format!(
			"the dump taken before the cut stays at {}",
			dump.display()
		));
	}
	let back = (|| -> Result<(), String> {
		let _ = stack.podup(&["stop", "db"]);
		stack.write_compose(&record.compose)?;
		stack.podup(&["up", "-d"])
	})();
	back.map_err(|error| {
		format!(
			"cannot put PostgreSQL {from} back after the cut ({error}); the upgrade record stays, and `stack up` refuses until `sudo epistle db upgrade` succeeds"
		)
	})?;
	stack.end_marker()
}

/// Whether the stack came back healthy on the new major: `mail` reports
/// healthy and the `config`, `ports` and `db` checks pass, the same bar a
/// `stack update` has to clear. `Err` names what failed.
fn verify(stack: &mut impl Stack) -> Result<(), String> {
	stack
		.wait_healthy("mail")
		.map_err(|error| format!("mail did not come back healthy ({error})"))?;
	let failing = stack.failing_checks();
	if failing.is_empty() {
		return Ok(());
	}
	let named: Vec<String> = failing
		.iter()
		.map(|(area, detail)| format!("{area}: {detail}"))
		.collect();
	Err(format!("status fails ({})", named.join("; ")))
}

#[cfg(test)]
mod tests;
