//! Sending the accumulated DMARC aggregate reports.
//!
//! Pulled out of `mod.rs` so the module stays under the per-file line
//! limit: this is the part of the aggregate report that talks to the
//! network (DNS lookups and the outbound mail path).

use std::path::{Path, PathBuf};

use crate::smtp::session::AcceptedMessage;
use crate::util::blocking::may_block;

use super::super::report::{build_email, build_xml};
use super::{
	LookupError, Sender, authorized_external, day_period, is_older_than_cap, journal_lock,
	lookup_rua, parse_records, report_address,
};

/// Generate and queue reports for every completed reporting day that has
/// accumulated records. A domain's journal is kept while one of its
/// destinations is still pending: a destination the sink took is recorded
/// beside the journal and is not sent the same records again. The journal is
/// removed once every destination is served or given up. It is kept for the
/// next pass when a lookup failed with a transient DNS error, or when a
/// destination could not be checked or a report could not be handed to the
/// sink. It is kept up to the internal `MAX_AGE_DAYS` constant, so a
/// permanently broken record cannot pile up.
///
/// `today` is `"YYYYMMDD"` of the current day; completed days are those
/// that are older (different from `today`).
pub async fn flush_pending(sender: &Sender<'_>, today: &str) {
	let reports_root = sender.data_dir.join("dmarc-reports");
	let Ok(entries) = crate::util::fs_walk::rooted::read_dir(sender.data_dir, &reports_root) else {
		return;
	};

	for entry in entries.flatten() {
		let day = match entry.file_name().into_string() {
			Ok(s) if s != today && s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) => s,
			_ => continue,
		};

		let day_dir = entry.path();
		let Ok(domain_files) = crate::util::fs_walk::rooted::read_dir(sender.data_dir, &day_dir)
		else {
			continue;
		};

		let day_too_old = is_older_than_cap(today, &day);

		for domain_entry in domain_files.flatten() {
			if !domain_entry.file_type().is_ok_and(|kind| kind.is_file()) {
				continue;
			}
			let path = domain_entry.path();
			if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
				continue;
			}
			let from_domain = match path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) {
				Some(d) if !d.is_empty() => d,
				_ => continue,
			};

			// The records are read whole, so that the length read is known:
			// a record appended after it is kept when the journal is retired.
			let (read_len, records) = may_block(|| {
				let bytes = std::fs::read(&path).unwrap_or_default();
				(bytes.len() as u64, parse_records(&bytes))
			});
			if records.is_empty() {
				retire(&path, read_len, None);
				continue;
			}

			// Look up rua= for this domain's DMARC record, and the domain
			// that record belongs to: the domain itself, or its organisational
			// domain for a subdomain without a record of its own.
			let (policy_domain, rua) = match lookup_rua(sender.dns, &from_domain).await {
				Ok(found) => found,
				Err(LookupError::Transient) if !day_too_old => {
					// Transient DNS error, day is still recent: retry next pass.
					tracing::debug!(%from_domain, day, "DMARC record lookup failed; retrying next pass");
					continue;
				}
				Err(_) => {
					// No rua= or permanently-broken record, or the day has aged
					// past the cap: drop the file. We do not re-attempt old data
					// forever; RFC 7489 gives the receiver ~7 days to report.
					retire(&path, read_len, None);
					continue;
				}
			};

			let (period_start, period_end) = day_period(&day);
			let reporting = sender.reporting_domain;
			// Set when a destination could not be checked or its report could
			// not be queued: the journal then waits for the next pass.
			let mut retry = false;
			// The destinations whose report the sink took, in this pass or an
			// earlier one. They are not sent the same records again.
			let mut served = served_destinations(&path);
			// One identifier per emitted report, shared by every destination of
			// it. It does not repeat the domain or the period: another instance,
			// or a second pass over a restored day, must not reuse it.
			let report_id = uuid::Uuid::now_v7().to_string();
			// A full journal is thousands of records to format and compress.
			let gz = may_block(|| {
				build_xml(
					sender.org_name,
					sender.org_email,
					&report_id,
					period_start,
					period_end,
					&policy_domain,
					&records,
				)
			});

			for uri in &rua {
				let Some(to_addr) = report_address(uri) else {
					tracing::debug!(%policy_domain, %uri, "DMARC rua= is not a usable mailto: address; skipping");
					continue;
				};
				if served.iter().any(|done| done.as_str() == to_addr) {
					continue;
				}
				// RFC 7489 §7.1: when the rua= domain is not the policy
				// domain (or a subdomain sharing its organizational
				// domain), only send if the policy domain authorizes the
				// destination via
				// `<policy domain>._report._dmarc.<rua domain>`.
				match authorized_external(&policy_domain, to_addr, sender.dns).await {
					Ok(true) => {}
					Ok(false) => {
						tracing::debug!(
							%policy_domain,
							rua = %to_addr,
							"DMARC external destination not authorized; skipping"
						);
						continue;
					}
					Err(_) => {
						tracing::debug!(
							%policy_domain,
							rua = %to_addr,
							"DMARC destination authorization lookup failed; retrying next pass"
						);
						retry = true;
						continue;
					}
				}
				let email_bytes = build_email(
					sender.org_email,
					&policy_domain,
					to_addr,
					&report_id,
					period_start,
					period_end,
					reporting,
					reporting,
					sender.now,
					&gz,
					sender.auto_submitted,
					sender.auto_response_suppress,
				);
				let message = AcceptedMessage {
					reverse_path: format!("postmaster@{reporting}"),
					recipients: vec![to_addr.to_string()],
					data: crate::util::header_block::frame_generated(email_bytes),
					require_tls: false,
					mailbox: None,
					tlsrpt_verified: false,
					sender_verified: false,
					no_dsn: Vec::new(),
				};
				// Queuing writes and syncs the spool, signs, and for a local
				// destination waits for that account's delivery lock.
				let queued = may_block(|| sender.sink.deliver(message));
				match queued {
					Ok(()) => served.push(to_addr.to_string()),
					Err(error) => {
						tracing::warn!(%error, %policy_domain, "DMARC report not queued");
						retry = true;
					}
				}
			}
			if retry && !day_too_old {
				retire(&path, read_len, Some(served.as_slice()));
			} else {
				retire(&path, read_len, None);
			}
		}

		// Remove empty day directory (if every domain was processed).
		let _ = std::fs::remove_dir(&day_dir);
	}
}

/// Ends the journal `path`, of which the flush has read the first `read_len`
/// bytes. With `served` set, the journal stays for the destinations still
/// pending and the destinations served so far are written beside it. Without
/// it, the journal is done: it is removed, unless records were appended since
/// the read, in which case only those are kept, for every destination of the
/// next pass. The journal lock is held for the whole step, so an append is
/// never lost between the read and the removal.
pub(super) fn retire(path: &Path, read_len: u64, served: Option<&[String]>) {
	may_block(|| retire_locked(path, read_len, served));
}

fn retire_locked(path: &Path, read_len: u64, served: Option<&[String]>) {
	let lock = journal_lock(path);
	let _journal = lock.lock().unwrap_or_else(|poison| poison.into_inner());
	let length = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
	match served {
		Some(list) => {
			let _ = std::fs::write(served_path(path), list.join("\n"));
		}
		None if length <= read_len => {
			let _ = std::fs::remove_file(path);
			let _ = std::fs::remove_file(served_path(path));
		}
		None => {
			let bytes = std::fs::read(path).unwrap_or_default();
			let tail = bytes.get(read_len as usize..).unwrap_or_default();
			let temp = path.with_extension("tmp");
			if std::fs::write(&temp, tail)
				.and_then(|()| std::fs::rename(&temp, path))
				.is_ok()
			{
				let _ = std::fs::remove_file(served_path(path));
			}
		}
	}
}

/// The destinations the sink took in an earlier pass over the journal `path`.
fn served_destinations(path: &Path) -> Vec<String> {
	std::fs::read_to_string(served_path(path))
		.map(|text| text.lines().map(str::to_owned).collect())
		.unwrap_or_default()
}

/// The file beside the journal `path` that lists its served destinations.
/// It does not end in `.jsonl`, so the flush does not read it as a journal.
fn served_path(path: &Path) -> PathBuf {
	path.with_extension("served")
}
