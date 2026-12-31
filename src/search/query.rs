//! Planning: the candidate messages the index proposes for a query.
//!
//! A plan is a superset of the messages that match, so the scan that follows
//! it returns exactly what the scan alone would. The messages the index does
//! not cover (queued, or not yet reached by a rebuild) are always added. A term
//! the index cannot answer (fewer than three characters, a NOT, a header, a
//! partial index) has no plan and does not narrow the candidates. An AND keeps
//! the intersection of its plans; an OR keeps the union when both sides have one.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use super::{Index, MessageKey, SearchError, fold, trigrams};
use crate::imap::command::SearchKey;
use crate::storage::MessageCrypto;
use crate::util::path_component::AccountRoot;

/// Time one query, all its terms together, may spend on the index before the
/// scan takes over.
const BUDGET: Duration = Duration::from_secs(5);

/// Candidates one term may return before the scan takes over.
const CAP: usize = 100_000;

/// The candidates of one text term, or `None` when the index cannot answer it.
fn plan(
	index: &Index,
	needle: &str,
	covered: &mut HashSet<MessageKey>,
	deadline: Instant,
) -> Result<Option<HashSet<MessageKey>>, SearchError> {
	let folded = fold(needle);
	if trigrams(&folded).is_empty() || Instant::now() >= deadline {
		return Ok(None);
	}
	let found = index.scan(&folded, deadline, CAP, covered)?;
	Ok(found.map(|ids| ids.into_iter().collect()))
}

/// The intersection of the plans that exist; `None` when none does.
fn intersect(plans: Vec<HashSet<MessageKey>>) -> Option<HashSet<MessageKey>> {
	let mut plans = plans.into_iter();
	let first = plans.next()?;
	Some(plans.fold(first, |kept, next| {
		kept.intersection(&next).copied().collect()
	}))
}

/// The plan of an IMAP search key. A key the index does not answer is `None`.
///
/// Every key is planned, because the indexed text holds the text each scan
/// compares (see `readings`):
/// - `TEXT` and `BODY`: a substring of the searchable text.
/// - `FROM`, `TO`, `CC`, `BCC`: the address form of a field value, or else its
///   decoded text, which the searchable text holds.
/// - `SUBJECT` and `HEADER`: the decoded value of one field, which the
///   searchable text holds (decoded lines, or the stored block).
fn key_plan(
	index: &Index,
	key: &SearchKey,
	present: &[MessageKey],
	deadline: Instant,
) -> Result<Option<HashSet<MessageKey>>, SearchError> {
	match key {
		SearchKey::Text(needle) | SearchKey::Body(needle) | SearchKey::Header(_, needle) => {
			// Coverage is each term's own: a message published between two
			// terms is uncovered for the earlier one and stays a candidate.
			let mut covered = HashSet::new();
			let proposed = plan(index, needle, &mut covered, deadline)?;
			Ok(proposed.map(|mut found| {
				found.extend(present.iter().filter(|id| !covered.contains(id)).copied());
				found
			}))
		}
		SearchKey::Or(a, b) => match (
			key_plan(index, a, present, deadline)?,
			key_plan(index, b, present, deadline)?,
		) {
			(Some(left), Some(right)) => Ok(Some(left.union(&right).copied().collect())),
			_ => Ok(None),
		},
		SearchKey::And(keys) => {
			let mut plans = Vec::new();
			for key in keys {
				if let Some(found) = key_plan(index, key, present, deadline)? {
					plans.push(found);
				}
			}
			Ok(intersect(plans))
		}
		_ => Ok(None),
	}
}

/// The most bytes of the queue files, or of the missed names, a search reads.
/// Past it, told by the size of the file, the scan answers.
const MAX_SEARCHED_BYTES: u64 = 640 * 1024;

/// The most messages of missed mailboxes a search collects.
const MAX_SEARCHED_MISSED: usize = 20_000;

#[cfg(test)]
thread_local! {
	/// [`MAX_SEARCHED_BYTES`] for the running test.
	pub(super) static SEARCHED_BYTES: std::cell::Cell<u64> =
		const { std::cell::Cell::new(MAX_SEARCHED_BYTES) };
}

fn searched_bytes() -> u64 {
	#[cfg(test)]
	return SEARCHED_BYTES.get();
	#[cfg(not(test))]
	MAX_SEARCHED_BYTES
}

/// What the index does not cover: the messages a pending rebuild has not
/// reached or could not list, and the messages still in the queue. Read before any segment: a
/// message that leaves either set afterwards was written to a segment first.
fn uncovered(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	deadline: Instant,
) -> Option<Vec<MessageKey>> {
	// A long list is not read for every search: the scan reads the folder anyway.
	let most = searched_bytes();
	if super::rebuild::too_long_to_read(root.as_path())
		|| super::missed::bytes(root.as_path()).ok()? > most
		|| super::queue::pending_bytes(root.as_path()).ok()? > most
	{
		return None;
	}
	// Asked first: a name leaves that set only after its ids are in the list.
	let mut ids = super::missed::unopened(root, crypto, MAX_SEARCHED_MISSED, deadline)?;
	ids.extend(super::rebuild::uncovered(root.as_path()).ok()?);
	ids.extend(super::queue::pending_ids(root.as_path()).ok()?);
	Some(ids)
}

/// Add `uncovered` to the plan. `None` (a scan) stays `None`.
fn with_uncovered(
	uncovered: Vec<MessageKey>,
	plan: Option<HashSet<MessageKey>>,
) -> Option<HashSet<MessageKey>> {
	let mut plan = plan?;
	plan.extend(uncovered);
	Some(plan)
}

/// A damaged index is answered by the scan, and the account is marked for the
/// background pass to rebuild.
fn damaged(root: &AccountRoot) {
	// Logged once: the marker stays until the next pass rebuilds the index.
	if super::needs_rebuild(root.as_path()) {
		return;
	}
	match super::segments::mark_rebuild(root.as_path()) {
		Ok(()) => tracing::warn!(
			event = "search.index_damaged",
			"a segment of the search index is damaged; searches scan until the next pass rebuilds it"
		),
		Err(error) => tracing::warn!(
			event = "search.index_marker_failed",
			"the rebuild marker could not be written: {error}"
		),
	}
}

/// The candidates for the criteria of an IMAP SEARCH, or `None` for a scan of
/// every message. Any failure of the index is a scan. Every message of
/// `present` that no segment holds a record of is a candidate, whatever else
/// was lost.
pub(crate) fn imap_candidates(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	criteria: &[SearchKey],
	present: &[MessageKey],
) -> Option<HashSet<MessageKey>> {
	// One deadline for the whole SEARCH, however many terms it has.
	let deadline = Instant::now() + BUDGET;
	crate::util::blocking::may_block(|| {
		index_imap_candidates(root, crypto, criteria, present, deadline)
	})
}

pub(super) fn index_imap_candidates(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	criteria: &[SearchKey],
	present: &[MessageKey],
	deadline: Instant,
) -> Option<HashSet<MessageKey>> {
	let index = Index::open(root, crypto).ok()??;
	let uncovered = uncovered(root, crypto, deadline)?;
	let mut plans = Vec::new();
	for key in criteria {
		match key_plan(&index, key, present, deadline) {
			Ok(Some(found)) => plans.push(found),
			Ok(None) => {}
			Err(error) => {
				if matches!(error, SearchError::Damaged) {
					damaged(root);
				}
				return None;
			}
		}
	}
	with_uncovered(uncovered, intersect(plans))
}

#[cfg(test)]
/// The candidates for the text terms every message of a query must meet,
/// or `None` for a scan. A term the index cannot answer is left to the scan.
pub(crate) fn text_candidates(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	needles: &[&str],
) -> Option<HashSet<MessageKey>> {
	crate::util::blocking::may_block(|| index_text_candidates(root, crypto, needles))
}

#[cfg(test)]
fn index_text_candidates(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	needles: &[&str],
) -> Option<HashSet<MessageKey>> {
	let index = Index::open(root, crypto).ok()??;
	let uncovered = uncovered(root, crypto, Instant::now() + BUDGET)?;
	let mut plans = Vec::new();
	for needle in needles {
		match plan(&index, needle, &mut HashSet::new(), Instant::now() + BUDGET) {
			Ok(Some(found)) => plans.push(found),
			Ok(None) => {}
			Err(error) => {
				if matches!(error, SearchError::Damaged) {
					damaged(root);
				}
			}
		}
	}
	with_uncovered(uncovered, intersect(plans))
}
