//! DMARC aggregate report accumulation and flushing (RFC 7489 §7.2).
//!
//! Records are written as JSONL to
//! `{data_dir}/dmarc-reports/{YYYYMMDD}/{from_domain}.jsonl`
//! by `record_delivery()` during inbound SMTP processing. The day
//! directory holds at most [`MAX_FILES_PER_DAY`] files and each file at
//! most [`MAX_FILE_BYTES`]: a record past either cap is dropped.
//!
//! `flush_pending` reads completed-day directories, generates XML reports
//! and queues one message per `mailto:` `rua=` through the [`Sender`]'s
//! `MessageSink` (so the outbound mail is DKIM-signed like any other).
//! It lives in `flush.rs`, the part that talks to the network.

use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::SystemTime;

use crate::smtp::sink::MessageSink;
use crate::spf::DnsFailure;
use crate::spf::DnsLookup;

use super::report::DeliveryRecord;

mod flush;
pub use flush::flush_pending;

/// How long a day's records are kept without a successful delivery
/// attempt. A day older than this is dropped regardless: the report is
/// stale and the data has been kept as long as the spec advises.
const MAX_AGE_DAYS: u64 = 7;

/// Most journal files one day directory may hold.
///
/// Every file is one `From:` domain, and that domain comes from an
/// unauthenticated sender: a day of mail from N domains would otherwise
/// create N files, and the hourly flush would look up N DNS records and
/// build N reports out of them. Past the cap a record for a domain that
/// has no file yet is dropped; a domain that already has one keeps
/// receiving records.
pub const MAX_FILES_PER_DAY: usize = 2000;

/// Largest a journal file may grow, in bytes.
///
/// The file is read whole when its report is built, so this bounds the
/// memory one domain's report costs as well as the disk it takes. Past
/// the cap the record is dropped.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The days whose drops were already reported, so a flood of dropped
/// records leaves one debug line per day and not one per message. The
/// table keeps a handful of days: it only has to outlive a day boundary.
static REPORTED_DROPS: LazyLock<Mutex<Vec<String>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// The lock of each journal file, so that concurrent deliveries neither
/// interleave their lines in one file nor wait for deliveries to other
/// files. An entry is held weakly: it is dropped once no delivery holds it.
static JOURNAL_LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> =
	LazyLock::new(|| Mutex::new(HashMap::new()));

/// How many day directories keep their file count in memory.
const DAYS_COUNTED: usize = 8;

/// A day directory and its file count, `None` until it is read from the disk.
type DayCount = (PathBuf, Arc<Mutex<Option<usize>>>);

/// The file count of each recent day directory, read from the disk once
/// and corrected by every file made. Each count sits behind its own lock,
/// which also serialises the creation of files in that directory, so two
/// new domains cannot pass the cap together.
static DAY_COUNTS: LazyLock<Mutex<Vec<DayCount>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Where the reports go and who signs them.
pub struct Sender<'a> {
	/// The server's data directory (report journal root).
	pub data_dir: &'a Path,
	/// Human-readable organization name embedded in the report XML.
	pub org_name: &'a str,
	/// Address the reports come from: the `From:` header of the report
	/// message and the `<email>` contact embedded in the report XML. The
	/// operator chooses it (`[queue] dmarc_report_from`); by default it is
	/// `postmaster@<hostname>`.
	pub org_email: &'a str,
	/// The server's host name; appears in the report as the submitter, in
	/// the `Message-ID:` and as the domain of the envelope sender of every
	/// outgoing report message.
	pub reporting_domain: &'a str,
	/// Resolver for `_dmarc` and `<policy>._report._dmarc.<rua>` lookups.
	pub dns: &'a dyn DnsLookup,
	/// Outbound mail path for `mailto:` reports. The same sink used for
	/// regular outgoing mail, so DKIM signing happens transparently.
	pub sink: &'a dyn MessageSink,
	/// Time the `Date:` header of outgoing report messages is taken from.
	/// Injected so tests can pin the value.
	pub now: SystemTime,
	/// Whether outgoing report messages carry
	/// `Auto-Submitted: auto-generated`.
	pub auto_submitted: bool,
	/// Whether generated mail asks Exchange to suppress automatic responses.
	pub auto_response_suppress: bool,
}

/// Write one delivery record to the per-domain JSONL file for today.
///
/// The day directory holds at most [`MAX_FILES_PER_DAY`] files and a
/// file at most [`MAX_FILE_BYTES`]: past either cap the record is
/// dropped, so a sender that invents a domain per message cannot make
/// the journal grow without bound. Errors are logged but not propagated
/// — losing a few records is preferable to blocking the delivery path.
pub fn record_delivery(data_dir: &Path, today: &str, record: &DeliveryRecord) {
	let dir = data_dir.join("dmarc-reports").join(today);
	let Some(path) = record_path(&dir, &record.header_from) else {
		tracing::debug!(domain = ?record.header_from, "dmarc record not kept: not a host name");
		return;
	};
	let mut line = match serde_json::to_string(record) {
		Ok(line) => line.into_bytes(),
		Err(error) => {
			tracing::warn!(%error, "cannot serialize dmarc record");
			return;
		}
	};
	// The newline is part of the one write, so the record is never split
	// from its line end.
	line.push(b'\n');
	// The directory and the journal are disk work that may wait for another
	// delivery's write, so they run where the runtime worker is handed over.
	crate::util::blocking::may_block(|| {
		if let Err(error) = crate::storage::create_private_dir(data_dir, &dir) {
			tracing::warn!(path = %dir.display(), %error, "cannot create dmarc record directory");
			return;
		}
		append_record(&path, &dir, &line, today);
	});
}

/// The cap check and the append of one record to the journal `path` in the
/// day directory `dir`, under the lock of that journal.
fn append_record(path: &Path, dir: &Path, line: &[u8], today: &str) {
	let journal = journal_lock(path);
	let _journal = journal.lock().unwrap_or_else(|poison| poison.into_inner());
	let mut options = std::fs::OpenOptions::new();
	options.create(true).append(true).read(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let opened = if let Ok(metadata) = std::fs::metadata(path) {
		// The domain already has its file: it keeps receiving records as
		// long as the file stays under the size cap.
		if metadata.len() + line.len() as u64 > MAX_FILE_BYTES {
			report_drop(today, "the file reached the size cap");
			return;
		}
		options.open(path)
	} else {
		// A new domain needs a new file, and the day directory holds a
		// bounded number of them.
		let day = day_count(dir);
		let mut count = day.lock().unwrap_or_else(|poison| poison.into_inner());
		let files = count.get_or_insert_with(|| count_files(dir));
		if *files >= MAX_FILES_PER_DAY {
			// Files the flush removed are not subtracted from the count, so
			// the directory is counted again before a record is refused.
			*files = count_files(dir);
			if *files >= MAX_FILES_PER_DAY {
				report_drop(today, "the day directory reached the file cap");
				return;
			}
		}
		let opened = options.open(path);
		if opened.is_ok() {
			*files += 1;
		}
		opened
	};
	let Ok(mut file) = opened else {
		tracing::warn!(path = %path.display(), "cannot open dmarc record file");
		return;
	};
	// A write that failed part-way leaves a line without its end; the record
	// starts a line of its own rather than joining that one.
	let mut line = line.to_vec();
	if !ends_in_newline(&mut file) {
		line.insert(0, b'\n');
	}
	use std::io::Write;
	if let Err(error) = file.write_all(&line) {
		tracing::warn!(path = %path.display(), %error, "cannot write dmarc record");
	}
}

/// The lock of the journal `path`. The same lock is returned to every
/// caller while one of them holds it.
fn journal_lock(path: &Path) -> Arc<Mutex<()>> {
	let mut locks = JOURNAL_LOCKS
		.lock()
		.unwrap_or_else(|poison| poison.into_inner());
	if let Some(lock) = locks.get(path).and_then(Weak::upgrade) {
		return lock;
	}
	locks.retain(|_, lock| lock.strong_count() > 0);
	let lock = Arc::new(Mutex::new(()));
	locks.insert(path.to_path_buf(), Arc::downgrade(&lock));
	lock
}

/// The file count of the day directory `dir`, behind its own lock. Once
/// [`DAYS_COUNTED`] days are kept, the oldest day that nobody holds makes
/// room for a new one.
fn day_count(dir: &Path) -> Arc<Mutex<Option<usize>>> {
	let mut days = DAY_COUNTS
		.lock()
		.unwrap_or_else(|poison| poison.into_inner());
	if let Some((_, count)) = days.iter().find(|(day, _)| day.as_path() == dir) {
		return Arc::clone(count);
	}
	let count = Arc::new(Mutex::new(None));
	if days.len() >= DAYS_COUNTED {
		let unheld = days
			.iter()
			.position(|(_, held)| Arc::strong_count(held) == 1);
		let Some(index) = unheld else {
			// Every kept day is in use: this one is counted without being kept,
			// so the table never grows past its cap.
			return count;
		};
		days.remove(index);
	}
	days.push((dir.to_path_buf(), Arc::clone(&count)));
	count
}

/// Whether the journal ends in a newline, or is empty. A read that fails
/// counts as not ending in one: the newline it then adds only leaves an empty
/// line, which the reader skips.
fn ends_in_newline(file: &mut std::fs::File) -> bool {
	use std::io::{Read, Seek, SeekFrom};
	let length = file.metadata().map_or(0, |metadata| metadata.len());
	if length == 0 {
		return true;
	}
	let mut last = [0u8; 1];
	let read = file
		.seek(SeekFrom::End(-1))
		.and_then(|_| file.read_exact(&mut last));
	read.is_ok() && last[0] == b'\n'
}

/// How many files the day directory holds. The count stops at
/// [`MAX_FILES_PER_DAY`]: the answer is only used to know whether the
/// cap is reached.
fn count_files(dir: &Path) -> usize {
	let Ok(entries) = std::fs::read_dir(dir) else {
		return 0;
	};
	entries
		.flatten()
		.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
		.take(MAX_FILES_PER_DAY)
		.count()
}

/// Report a dropped record at debug level, once per day.
fn report_drop(today: &str, reason: &'static str) {
	let mut reported = REPORTED_DROPS
		.lock()
		.unwrap_or_else(|poison| poison.into_inner());
	if reported.iter().any(|day| day == today) {
		return;
	}
	if reported.len() >= 8 {
		reported.remove(0);
	}
	reported.push(today.to_string());
	drop(reported);
	tracing::debug!(day = today, reason, "dmarc delivery record dropped");
}

enum LookupError {
	/// The lookup did not return a usable `rua=` (no record, no `rua=` tag,
	/// record that is not a `v=DMARC1` policy, or a malformed record).
	Permanent,
	/// A transient DNS error; retrying later may succeed.
	Transient,
}

/// The `rua=` list of the DMARC record that applies to `domain`, and the
/// domain that record belongs to. A subdomain that publishes no record of its
/// own takes the record of its organisational domain, as the evaluation does,
/// so the report names that domain as the policy domain.
async fn lookup_rua(
	dns: &dyn DnsLookup,
	domain: &str,
) -> Result<(String, Vec<String>), LookupError> {
	let (published, rua) = rua_at(dns, domain).await?;
	if !rua.is_empty() {
		return Ok((domain.to_string(), rua));
	}
	let organizational = super::evaluate::organizational_domain(domain);
	if published || organizational == domain {
		return Err(LookupError::Permanent);
	}
	let (_, rua) = rua_at(dns, &organizational).await?;
	if rua.is_empty() {
		return Err(LookupError::Permanent);
	}
	Ok((organizational, rua))
}

/// Whether `_dmarc.<name>` publishes a DMARC record at all, and the `rua=` of
/// that record. Several records mean none applies (RFC 7489 section 6.6.3), as
/// the evaluation reads them, so they count as no record at all.
async fn rua_at(dns: &dyn DnsLookup, name: &str) -> Result<(bool, Vec<String>), LookupError> {
	let txt = format!("_dmarc.{name}");
	let records = match dns.txt(&txt).await {
		Ok(records) => records,
		Err(DnsFailure::Temporary) => return Err(LookupError::Transient),
	};
	let mut parsed: Vec<_> = records
		.iter()
		.filter_map(|record| super::record::parse(record))
		.collect();
	if parsed.len() != 1 {
		return Ok((false, Vec::new()));
	}
	match parsed.swap_remove(0) {
		Ok(dmarc) => Ok((true, dmarc.rua)),
		Err(()) => Ok((true, Vec::new())),
	}
}

/// The mailbox of a `mailto:` `rua=` URI, or `None` when it is not a plain
/// `local@domain` address. The URI comes from a TXT record the sending
/// domain controls and ends up in the `To:` header of a message we sign,
/// so anything that could break out of that header (CR, LF, spaces,
/// commas, angle brackets, quotes) is refused rather than escaped.
pub(crate) fn report_address(uri: &str) -> Option<&str> {
	let mailbox = uri.strip_prefix("mailto:")?.split('?').next()?;
	crate::util::address::plain_mailbox(mailbox).map(|_| mailbox)
}

/// RFC 7489 §7.1: an `rua=` is authorized to receive reports for
/// `policy_domain` when the local-part is not interesting and either:
///
/// - the `rua` domain matches the policy domain (case-insensitive), or
/// - the `rua` domain is a subdomain of the same organizational domain as
///   the policy domain, or
/// - the policy domain publishes a TXT record at
///   `<policy>._report._dmarc.<rua domain>` whose value starts with
///   `v=DMARC1`.
///
/// The authorization record is published by the receiving domain. A transient
/// DNS failure is an error, not a refusal: without the record we cannot tell an
/// authorized collector from a third party, so the report waits for the next
/// pass.
async fn authorized_external(
	policy_domain: &str,
	to_address: &str,
	dns: &dyn DnsLookup,
) -> Result<bool, LookupError> {
	let Some((_, rua_domain)) = to_address.rsplit_once('@') else {
		return Ok(false);
	};
	let rua_domain = rua_domain.to_ascii_lowercase();
	let policy_domain = policy_domain.to_ascii_lowercase();

	if rua_domain == policy_domain {
		return Ok(true);
	}
	if rua_domain.ends_with(&format!(".{policy_domain}")) {
		return Ok(true);
	}
	let policy_org = super::evaluate::organizational_domain(&policy_domain);
	if super::evaluate::organizational_domain(&rua_domain) == policy_org {
		return Ok(true);
	}
	let probe = format!("{policy_domain}._report._dmarc.{rua_domain}");
	let records = match dns.txt(&probe).await {
		Ok(records) => records,
		Err(DnsFailure::Temporary) => return Err(LookupError::Transient),
	};
	Ok(records.iter().any(|record| {
		record
			.trim_start()
			.to_ascii_lowercase()
			.starts_with("v=dmarc1")
	}))
}

/// True when `day` is more than [`MAX_AGE_DAYS`] before `today`.
/// Returns `false` for unparseable days so the day is not dropped on a
/// date-formatting glitch.
fn is_older_than_cap(today: &str, day: &str) -> bool {
	let Some(today_secs) = day_to_unix(today) else {
		return false;
	};
	let Some(day_secs) = day_to_unix(day) else {
		return false;
	};
	today_secs.saturating_sub(day_secs) > MAX_AGE_DAYS * 86_400
}

fn day_to_unix(day: &str) -> Option<u64> {
	if day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
		return None;
	}
	let y: u64 = day[..4].parse().ok()?;
	let m: u64 = day[4..6].parse().ok()?;
	let d: u64 = day[6..8].parse().ok()?;
	let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
	let era = y / 400;
	let yoe = y - era * 400;
	let doy = (153 * m + 2) / 5 + d - 1;
	let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	Some((era * 146_097 + doe).wrapping_sub(719_468) * 86_400)
}

/// The journal of `domain` in the day directory `dir`. The name is the domain
/// itself, so each domain has its own journal. A domain with a character no
/// host name has (anything but ASCII letters, digits, hyphens, dots and
/// underscores) has none: mapping such a character to an underscore would let
/// `a/b.com` write into the journal of `a_b.com`.
fn record_path(dir: &Path, domain: &str) -> Option<PathBuf> {
	let host_name = domain
		.chars()
		.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
	host_name.then(|| dir.join(format!("{domain}.jsonl")))
}

#[cfg(test)]
fn read_records(path: &Path) -> Vec<DeliveryRecord> {
	std::fs::read(path)
		.map(|bytes| parse_records(&bytes))
		.unwrap_or_default()
}

/// The records of a journal's bytes, one per line; a line that is not a
/// record is skipped.
fn parse_records(bytes: &[u8]) -> Vec<DeliveryRecord> {
	bytes
		.lines()
		.map_while(Result::ok)
		.filter(|l| !l.is_empty())
		.filter_map(|l| serde_json::from_str::<DeliveryRecord>(&l).ok())
		.collect()
}

/// Convert a `"YYYYMMDD"` day string to a (period_start, period_end) in Unix seconds.
fn day_period(day: &str) -> (u64, u64) {
	let start = day_to_unix(day).unwrap_or(0);
	(start, start + 86_400)
}

/// Return today's date as `"YYYYMMDD"` using the given Unix timestamp.
pub fn unix_to_day(ts: u64) -> String {
	// Reverse Hinnant: days since epoch → Gregorian.
	let days = ts / 86400;
	let z = days.wrapping_add(719468);
	let era = z / 146097;
	let doe = z - era * 146097;
	let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	let y = yoe + era * 400;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let d = doy - (153 * mp + 2) / 5 + 1;
	let m = if mp < 10 { mp + 3 } else { mp - 9 };
	let y = if m <= 2 { y + 1 } else { y };
	format!("{y:04}{m:02}{d:02}")
}

#[cfg(test)]
mod tests;
