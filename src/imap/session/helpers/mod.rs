use super::super::command::SequenceSet;
use super::mailbox::Snapshot;
use super::{
	Command, SavedSearch, SearchKey, mailbox, search_content, search_fields, search_header,
};
pub(super) use crate::util::header::header_value as header_value_raw;

/// The command verb when it relies on message sequence numbers (and so is
/// refused under UIDONLY), or `None` for UID-based and non-sequence commands.
pub(super) fn sequence_command(command: &Command) -> Option<&'static str> {
	match command {
		Command::Fetch { uid: false, .. } => Some("FETCH"),
		Command::Store { uid: false, .. } => Some("STORE"),
		Command::Search { uid: false, .. } => Some("SEARCH"),
		Command::Sort { uid: false, .. } => Some("SORT"),
		Command::Thread { uid: false, .. } => Some("THREAD"),
		Command::Copy {
			uid: false,
			remove_source,
			..
		} => Some(if *remove_source { "MOVE" } else { "COPY" }),
		_ => None,
	}
}

/// Whether `command` accepts the SEARCHRES `$` placeholder, and if so the
/// verb to surface in an error and the UID-kind (`true` for UID variants).
/// Returns `None` for commands that never reference a sequence set.
pub(super) fn dollar_command(command: &Command) -> Option<(&'static str, bool, &SequenceSet)> {
	match command {
		Command::Fetch { sequence, uid, .. } => Some(("FETCH", *uid, sequence)),
		Command::Store { sequence, uid, .. } => Some(("STORE", *uid, sequence)),
		Command::Copy { sequence, uid, .. } => {
			Some((if *uid { "UID COPY" } else { "COPY" }, *uid, sequence))
		}
		Command::UidExpunge { sequence } => Some(("UID EXPUNGE", true, sequence)),
		_ => None,
	}
}

/// The command verb, its UID kind and its criteria, for the commands whose
/// criteria may name the SEARCHRES `$` set: SEARCH, SORT and THREAD.
pub(super) fn criteria_command(command: &Command) -> Option<(&'static str, bool, &[SearchKey])> {
	match command {
		Command::Search { criteria, uid, .. } => {
			Some((if *uid { "UID SEARCH" } else { "SEARCH" }, *uid, criteria))
		}
		Command::Sort { criteria, uid, .. } => {
			Some((if *uid { "UID SORT" } else { "SORT" }, *uid, criteria))
		}
		Command::Thread { criteria, uid, .. } => {
			Some((if *uid { "UID THREAD" } else { "THREAD" }, *uid, criteria))
		}
		_ => None,
	}
}

/// Whether a criterion names the SEARCHRES `$` set, at any depth.
pub(super) fn names_saved_set(key: &SearchKey) -> bool {
	match key {
		SearchKey::Sequence(set) | SearchKey::UidSet(set) => set.saved,
		SearchKey::Or(a, b) => names_saved_set(a) || names_saved_set(b),
		SearchKey::Not(inner) => names_saved_set(inner),
		SearchKey::And(keys) => keys.iter().any(names_saved_set),
		_ => false,
	}
}

/// Format a SystemTime as an IMAP INTERNALDATE string (RFC 3501).
pub(super) fn format_internaldate(t: std::time::SystemTime) -> String {
	const MONTHS: [&str; 12] = [
		"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
	];
	let secs = t
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap_or_default()
		.as_secs();
	let (year, month, day) = epoch_to_ymd(secs / 86400);
	let hms = secs % 86400;
	format!(
		"{:2}-{}-{:04} {:02}:{:02}:{:02} +0000",
		day,
		MONTHS[month as usize - 1],
		year,
		hms / 3600,
		(hms % 3600) / 60,
		hms % 60
	)
}

/// Proleptic Gregorian calendar: days since Unix epoch → (year, month 1-12, day 1-31).
fn epoch_to_ymd(days: u64) -> (u64, u64, u64) {
	let z = days + 719_468;
	let era = z / 146_097;
	let doe = z % 146_097;
	let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
	let y = yoe + era * 400;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let d = doy - (153 * mp + 2) / 5 + 1;
	let m = if mp < 10 { mp + 3 } else { mp - 9 };
	let y = if m <= 2 { y + 1 } else { y };
	(y, m, d)
}

/// The UIDs of the SEARCHRES `$` set, ascending, for the search criteria of
/// one command. Any SAVE supplies them, whichever kind of SEARCH made it, so
/// the result is resolved once per command. It borrows the saved set, and is
/// empty when nothing was saved.
pub(super) fn saved_search_uids(saved: Option<&SavedSearch>) -> &[u32] {
	match saved {
		Some(saved) => saved.uids.as_slice(),
		None => &[],
	}
}

/// What the criteria of one command have read from one message. The raw
/// bytes and the searchable text are each loaded on first use, so every
/// criterion of the command shares one read and one decryption.
#[derive(Default)]
pub(super) struct MessageCache {
	raw: Option<Vec<u8>>,
	text: Option<String>,
}

impl MessageCache {
	/// The stored bytes of `message`; empty when they cannot be read.
	pub(super) fn raw(&mut self, snapshot: &Snapshot, message: &mailbox::MessageRef) -> &[u8] {
		self.raw
			.get_or_insert_with(|| snapshot.read(message).unwrap_or_default())
	}

	/// The searchable, lowercased text of `message` (see `search_content`).
	pub(super) fn text(&mut self, snapshot: &Snapshot, message: &mailbox::MessageRef) -> &str {
		if self.text.is_none() {
			let text = search_content::searchable(self.raw(snapshot, message));
			self.text = Some(text);
		}
		self.text.as_deref().unwrap_or_default()
	}
}

pub(super) fn search_matches(
	key: &SearchKey,
	message: &mailbox::MessageRef,
	seqno: u32,
	maxima: (u32, u32),
	snapshot: &Snapshot,
	cache: &mut MessageCache,
	saved: &[u32],
) -> bool {
	match key {
		SearchKey::All => true,
		SearchKey::Recent => false,
		SearchKey::FlagIs(flag, wanted) => {
			let has = if flag.is_keyword() {
				super::mailbox::flag_set_contains(&message.flags, flag)
			} else {
				message.flags.contains(flag)
			};
			has == *wanted
		}
		// UID criteria use the highest UID even in a non-UID search command.
		// `$` names the saved messages by UID, so it is tested against the UID
		// of each message whatever number the key was written with.
		SearchKey::Sequence(set) if set.saved => saved.binary_search(&message.uid).is_ok(),
		SearchKey::Sequence(set) => set.contains(seqno, maxima.0, saved),
		SearchKey::UidSet(set) => set.contains(message.uid, maxima.1, saved),
		SearchKey::Header(name, needle) => {
			search_header::header_matches(name, needle, cache.raw(snapshot, message))
		}
		SearchKey::Text(needle) => cache.text(snapshot, message).contains(needle.as_str()),
		SearchKey::Body(needle) => {
			search_fields::body_matches(needle, cache.text(snapshot, message))
		}
		SearchKey::Or(a, b) => {
			search_matches(a, message, seqno, maxima, snapshot, cache, saved)
				|| search_matches(b, message, seqno, maxima, snapshot, cache, saved)
		}
		SearchKey::Not(k) => !search_matches(k, message, seqno, maxima, snapshot, cache, saved),
		SearchKey::And(keys) => keys
			.iter()
			.all(|k| search_matches(k, message, seqno, maxima, snapshot, cache, saved)),
		SearchKey::Before(y, m, d) => internal_day(message) < date_to_epoch_day(*y, *m, *d),
		SearchKey::Since(y, m, d) => internal_day(message) >= date_to_epoch_day(*y, *m, *d),
		SearchKey::On(y, m, d) => internal_day(message) == date_to_epoch_day(*y, *m, *d),
		SearchKey::SentBefore(y, m, d) => {
			search_fields::sent_epoch_day(cache.raw(snapshot, message))
				.is_some_and(|day| day < date_to_epoch_day(*y, *m, *d))
		}
		SearchKey::SentSince(y, m, d) => {
			search_fields::sent_epoch_day(cache.raw(snapshot, message))
				.is_some_and(|day| day >= date_to_epoch_day(*y, *m, *d))
		}
		SearchKey::SentOn(y, m, d) => search_fields::sent_epoch_day(cache.raw(snapshot, message))
			.is_some_and(|day| day == date_to_epoch_day(*y, *m, *d)),
		SearchKey::Larger(n) => message.size > u64::from(*n),
		SearchKey::Smaller(n) => message.size < u64::from(*n),
		SearchKey::ModSeq(n) => message.modseq >= *n,
		SearchKey::Younger(n) => age_seconds(message.internal_date) <= i64::from(*n),
		SearchKey::Older(n) => age_seconds(message.internal_date) > i64::from(*n),
	}
}

/// Seconds elapsed from `t` to now. Negative when `t` is in the future.
fn age_seconds(t: std::time::SystemTime) -> i64 {
	match std::time::SystemTime::now().duration_since(t) {
		Ok(d) => d.as_secs() as i64,
		Err(e) => -((e.duration().as_secs().saturating_add(1)) as i64),
	}
}

/// Convert (year, month, day) UTC to days-since-Unix-epoch.
/// Algorithm: https://howardhinnant.github.io/date_algorithms.html
pub(super) fn date_to_epoch_day(year: u32, month: u8, day: u8) -> i64 {
	let y = year as i64 - if month <= 2 { 1 } else { 0 };
	let era = y.div_euclid(400);
	let yoe = y - era * 400;
	let m = month as i64;
	let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as i64 - 1;
	let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	era * 146097 + doe - 719468
}

/// The day of a message's INTERNALDATE in the zone it was given in, which
/// BEFORE, ON and SINCE compare (RFC 9051 §6.4.4).
fn internal_day(message: &mailbox::MessageRef) -> i64 {
	crate::imap::internal_date::local_day(message.internal_date, message.internal_zone)
}

/// The RFC 6154 special-use attribute for a well-known mailbox name, or an
/// empty string. Matching is case-insensitive on the leaf name. The session
/// answers through the account's recorded roles; this is the name table
/// alone, which an account with no roles gets.
#[cfg(test)]
pub(super) fn special_use_attribute(name: &str) -> &'static str {
	crate::imap::special_use::attribute(name)
}

/// Legacy recent keys remain unavailable after revision 2 is enabled.
pub(super) fn recent_command(command: &Command) -> bool {
	let criteria = match command {
		Command::Search { criteria, .. }
		| Command::Sort { criteria, .. }
		| Command::Thread { criteria, .. }
		| Command::Esearch { criteria, .. } => criteria,
		_ => return false,
	};
	criteria.iter().any(uses_recent)
}

fn uses_recent(key: &SearchKey) -> bool {
	match key {
		SearchKey::Recent => true,
		SearchKey::Not(key) => uses_recent(key),
		SearchKey::Or(a, b) => uses_recent(a) || uses_recent(b),
		SearchKey::And(keys) => keys.iter().any(uses_recent),
		_ => false,
	}
}

#[cfg(test)]
mod tests;
