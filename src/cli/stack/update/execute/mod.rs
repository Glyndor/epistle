//! Carrying out a planned `stack update` against an [`UpdateHost`] the
//! tests can fake: the pre-migration dump, the new compose file and the
//! podup steps.

use std::path::PathBuf;

use super::UpdatePlan;
use crate::cli::init::HOST_EPISTLE_PATH;
use crate::cli::stack::images::{Change, Outcome};

mod restart;

/// What carrying out an update needs from the host.
pub(super) trait UpdateHost {
	/// Whether the stack runs its own PostgreSQL (a `db` service).
	fn has_database(&self) -> bool;
	/// A plain SQL dump of the stack's database.
	fn dump(&mut self) -> Result<Vec<u8>, String>;
	/// Keep the dump as `pre-<version>-<timestamp>.sql.gz` under
	/// `data_dir/backups`, after removing the update dumps an earlier attempt
	/// left, and mark the attempt as pending.
	fn keep_dump(&mut self, sql: &[u8]) -> Result<PathBuf, String>;
	/// The dump an earlier attempt at this version kept, while that attempt is
	/// pending: it has neither come back healthy nor been rolled back.
	fn earlier_dump(&self) -> Option<PathBuf>;
	/// Delete the `pre-<version>-*` dumps once the update is verified, and end
	/// the attempt that kept them; returns how many went.
	fn discard_dumps(&mut self) -> Result<usize, String>;
	/// Remove the images the update stopped naming that no container uses.
	fn discard_images(&mut self, change: &Change) -> Result<Outcome, String>;
	/// Take the superuser attribute away from the `epistle` role when an
	/// older install still has it; `true` when it did.
	fn harden_database(&mut self) -> Result<bool, String>;
	/// Move the keys the compose file mounts out of data_dir and create
	/// any that are missing, the panel's among them when `panel` says the
	/// new stack runs it; one line per thing done.
	fn prepare_keys(&mut self, panel: bool) -> Result<Vec<String>, String>;
	/// Replace the compose file atomically.
	fn write_compose(&mut self, text: &str) -> Result<(), String>;
	/// Run one podup step.
	fn podup(&mut self, step: &[String]) -> Result<(), String>;
	/// Wait until `service` reports healthy.
	fn wait_healthy(&mut self, service: &str) -> Result<(), String>;
	/// Epoch seconds at which `service` started; `None` when it has no
	/// container.
	fn started_at(&mut self, service: &str) -> Result<Option<i64>, String>;
	/// The version the epistle binary bound at `path` in the running `service`
	/// reports.
	fn running_version(&mut self, service: &str, path: &str) -> Result<String, String>;
	/// Of `candidates`, the services whose definition, with the operator's
	/// override merged in, mounts the host's epistle binary.
	fn host_binary_services(
		&mut self,
		candidates: &[&'static str],
	) -> Result<Vec<(&'static str, String)>, String>;
	/// Whether the compose file runs the certificates container.
	fn runs_certs(&self) -> bool;
	/// Whether the compose file on disk runs `certs` and lets `mail` write the
	/// directory of the configuration `certs` starts with: a file from before
	/// the split mounted it read-only. `mail` has to be stopped before that
	/// directory is prepared, since it could swap a link into its place.
	fn mail_unprotected(&self) -> bool {
		false
	}
	/// Wait until `service` is up with the same start, the way `stack certs`
	/// judges the certificates container.
	fn wait_steady(&mut self, service: &str) -> Result<(), String>;
	/// The `status` areas a restart can break that now fail, with their
	/// detail.
	fn failing_areas(&mut self, areas: &[crate::cli::status::CheckArea]) -> Vec<(String, String)>;
	/// Report a line to the operator.
	fn log(&mut self, line: &str);
}

/// Carry out `plan`. `Err` says what failed and what was already changed.
pub(super) fn execute(host: &mut impl UpdateHost, plan: &UpdatePlan) -> Result<(), String> {
	for note in &plan.notes {
		host.log(note);
	}
	// The new server migrates the schema when it starts, and an older
	// binary cannot read a migrated schema. Without a dump taken before
	// that, `stack rollback` would have nothing to put back. A pending earlier
	// attempt at this version has already taken it, before the migration
	// that attempt ran, so that dump is used and no later one is taken: a
	// dump of the migrated schema is one the old binary cannot read. Once
	// that attempt has come back healthy or been rolled back, its dump is
	// not the database's state any more, so a new one is taken.
	if host.has_database() {
		let saved = match host.earlier_dump() {
			Some(earlier) => earlier,
			None => host
				.dump()
				.and_then(|sql| host.keep_dump(&sql))
				.map_err(|error| {
					format!(
						"cannot take the dump before the restart ({error}); nothing was changed"
					)
				})?,
		};
		host.log(&format!(
			"database dumped to {} before the restart",
			saved.display()
		));
	}
	// `mail` could write data_dir under a compose file from before the split
	// mounted the directory of `certs`'s configuration read-only. It stays
	// stopped until the new file mounts it, so nothing can put a link in the
	// place the directory is about to be made.
	if host.mail_unprotected() {
		host.log("stopping mail while the configuration directory of certs is prepared");
		host.podup(&["stop".to_string(), "mail".to_string()])?;
	}
	// The compose file mounts the keys from outside data_dir, so they have
	// to be there before podup reads it.
	for line in host.prepare_keys(plan.panel)? {
		host.log(&line);
	}
	if let Some(text) = &plan.rewrite {
		host.log("compose.yaml changes:");
		for line in &plan.diff {
			host.log(&format!("  {line}"));
		}
		host.write_compose(text)?;
	} else {
		host.log("compose.yaml is current");
	}
	let host_binary = restart::mounting(host, &plan.host_binary);
	let before = restart::started_before(host, &host_binary);
	// A `certs` the host-binary check above does not already restart reads
	// its configuration at start, and an earlier attempt, or a change made
	// with a restart deferred, may have written the file without the
	// container ever reading it. So it is restarted whenever `up` leaves it
	// running, whether or not this attempt changed the file.
	let config_watch =
		if host.runs_certs() && !host_binary.iter().any(|(service, _)| *service == "certs") {
			restart::started_before(host, &[("certs", HOST_EPISTLE_PATH.to_string())])
		} else {
			Vec::new()
		};
	for step in &plan.steps {
		host.podup(&step.0)?;
	}
	restart::restart_unrecreated(host, &before).map_err(|error| format!("{error}. {ROLLBACK}"))?;
	restart::restart_for_config(host, &config_watch)
		.map_err(|error| format!("{error}. {ROLLBACK}"))?;
	// Only now is `db` running with the admin secret mounted. Mail's open
	// sessions keep the renamed role's superuser until it reconnects.
	if host.has_database()
		&& host
			.harden_database()
			.map_err(|error| format!("{error}. {ROLLBACK}"))?
	{
		host.log("the epistle role no longer has SUPERUSER; epistle_admin holds it");
		host.podup(&["restart".to_string(), "mail".to_string()])
			.map_err(|error| format!("{error}. {ROLLBACK}"))?;
	}
	host.wait_healthy("mail")
		.map_err(|error| format!("{error}. {ROLLBACK}"))?;
	// A split stack renews the certificate in the `certs` container, which
	// `up` or the restart above has just started. The update waits for it to
	// settle the way `stack certs` does and fails when it does not: an
	// upgrade that reports success with nothing renewing is not an upgrade.
	let runs_certs = host.runs_certs();
	if runs_certs {
		host.wait_steady("certs")
			.map_err(|error| format!("{error}. {ROLLBACK}"))?;
	}
	// Before anything the rollback needs is removed.
	restart::verify(host, &before, env!("CARGO_PKG_VERSION"))
		.map_err(|error| format!("{error}. {ROLLBACK}"))?;
	let areas = restart_areas(runs_certs);
	let failing = host.failing_areas(&areas);
	if !failing.is_empty() {
		let named: Vec<String> = failing
			.iter()
			.map(|(area, detail)| format!("{area}: {detail}"))
			.collect();
		return Err(format!(
			"mail restarted but status fails ({}). {ROLLBACK}",
			named.join("; ")
		));
	}
	host.log(&format!(
		"mail is healthy and {} pass",
		areas
			.iter()
			.map(|area| area.name())
			.collect::<Vec<&str>>()
			.join(", ")
	));
	// The dumps only exist so `stack rollback` can put the schema back; a
	// verified update has nothing to go back from. A failure here is a
	// leftover, not a failed update.
	if host.has_database() {
		match host.discard_dumps() {
			Ok(0) => {}
			Ok(count) => host.log(&format!(
				"removed {count} dump(s) taken before the update, which came back healthy"
			)),
			Err(error) => host.log(&format!(
				"could not remove the dumps taken before the update: {error}"
			)),
		}
	}
	// The images of the previous release are only dead weight once the new
	// one runs; a failed update leaves them where they are. A failure here
	// is a leftover, not a failed update.
	match host.discard_images(&plan.images) {
		Ok(outcome) => {
			for reference in &outcome.removed {
				host.log(&format!(
					"removed the image {reference}, which the update stopped using"
				));
			}
			for line in &outcome.kept {
				host.log(&format!("kept the image {line}"));
			}
		}
		Err(error) => host.log(&format!(
			"could not tell which images the update left unused, so none was removed: {error}"
		)),
	}
	Ok(())
}

/// What a failed restart tells the operator to run.
const ROLLBACK: &str = "To go back to the previous version and, if the schema moved, the \
	database from before the update, run `sudo epistle stack rollback`";

/// The `status` areas a restart can break. DNS, TLS, the queue and the
/// antivirus depend on the world outside the restart (a recreated clamav
/// spends minutes downloading signatures), so they do not judge it.
const RESTART_AREAS: [crate::cli::status::CheckArea; 3] = [
	crate::cli::status::CheckArea::Config,
	crate::cli::status::CheckArea::Ports,
	crate::cli::status::CheckArea::Db,
];

/// The areas this restart has to pass: the ones above, plus the TLS area
/// when the compose file runs the certificates container. That area is the
/// one that reports the container, and the restart is what decides whether
/// it is up.
fn restart_areas(runs_certs: bool) -> Vec<crate::cli::status::CheckArea> {
	let mut areas = RESTART_AREAS.to_vec();
	if runs_certs {
		areas.push(crate::cli::status::CheckArea::Tls);
	}
	areas
}

#[cfg(test)]
mod tests;
