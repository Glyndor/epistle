//! Reading the audit log, newest first, a page at a time: the filters, the
//! cursor and the walk over the day files from their ends. One page reads a
//! bounded number of bytes, so a listing that finds little still answers,
//! with a cursor to go on from.

use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value};

use super::{FOLDER, day_number, file_name};
use crate::config::AUDIT_MAX_KEEP_DAYS;
use crate::directory_store::AccountId;
use crate::util::fs_walk::rooted;

/// The page size when the caller names none.
const DEFAULT_LIMIT: usize = 50;

/// Hard ceiling on page size.
const MAX_LIMIT: usize = 500;

/// The most bytes one page reads.
const MAX_SCAN: u64 = 8 * 1024 * 1024;

/// The bytes read at once, far more than a stored line takes.
const CHUNK: u64 = 64 * 1024;

/// What a caller asks for, as written: the query of `GET /api/v1/audit` and
/// the options of `epistle audit list`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Request {
	/// The event name, exact.
	pub(crate) event: Option<String>,
	/// The label of the API key that made the change, exact.
	pub(crate) key: Option<String>,
	/// An account name, or the pseudonym the log writes for it.
	pub(crate) account: Option<String>,
	/// A domain, case-insensitive.
	pub(crate) domain: Option<String>,
	/// The first UTC day, `YYYY-MM-DD`, inclusive.
	pub(crate) from: Option<String>,
	/// The last UTC day, `YYYY-MM-DD`, inclusive; today by default.
	pub(crate) to: Option<String>,
	/// The most events of the page.
	pub(crate) limit: Option<usize>,
	/// The `next_cursor` of the page before.
	pub(crate) cursor: Option<String>,
}

/// Why a request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Invalid {
	/// The field at fault.
	pub(crate) field: &'static str,
	/// Whether the value is out of range, rather than of the wrong shape.
	pub(crate) out_of_range: bool,
	/// What is wrong.
	pub(crate) message: &'static str,
}

/// Where a walk goes on: the bytes of the file of `day` below `offset`, then
/// the days before it. Events that arrive are appended above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
	day: u64,
	offset: u64,
}

impl Cursor {
	fn encode(self) -> String {
		let name = file_name(self.day);
		let day = name.strip_suffix(".jsonl").unwrap_or(&name);
		format!("{day}.{}", self.offset)
	}

	fn parse(text: &str) -> Option<Self> {
		let (day, offset) = text.split_once('.')?;
		if offset.is_empty() || !offset.bytes().all(|byte| byte.is_ascii_digit()) {
			return None;
		}
		Some(Self {
			day: day_number(day)?,
			offset: offset.parse().ok()?,
		})
	}
}

/// Where the log ends at one moment: the newest day, the bytes its file has,
/// and the bytes of the file of the day before. A line is stamped before its
/// writer waits for the lock, so one can still reach that day; no line of an
/// earlier one is on its way. The default is a log with no file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct End {
	day: u64,
	length: u64,
	before: u64,
}

impl End {
	/// The most bytes of the file of `day` that were there.
	fn of(self, day: u64) -> u64 {
		if day == self.day {
			self.length
		} else if day.checked_add(1) == Some(self.day) {
			self.before
		} else if day < self.day {
			u64::MAX
		} else {
			0
		}
	}
}

/// A request that was checked.
#[derive(Debug, Clone)]
pub(crate) struct Selection {
	event: Option<String>,
	key: Option<String>,
	/// The pseudonyms the named account may be written under.
	accounts: Option<Vec<String>>,
	domain: Option<String>,
	from: Option<u64>,
	to: u64,
	limit: usize,
	cursor: Option<Cursor>,
	end: Option<End>,
}

impl Selection {
	/// Leave out what is appended after `end`.
	pub(crate) fn end_at(&mut self, end: End) {
		self.end = Some(end);
	}

	/// The most events one page holds.
	pub(crate) fn limit(&self) -> usize {
		self.limit
	}

	/// Go on from the `next` cursor of a page. One that is not a cursor of
	/// this log is left aside.
	pub(crate) fn go_on(&mut self, next: &str) {
		self.cursor = Cursor::parse(next).or(self.cursor);
	}
}

/// The pseudonyms the log may hold for `name`, whose identifier is `id`: the
/// one the server writes now, the one of the identifier and the one derived
/// from the name. A value shaped like a pseudonym is also looked for as it is.
fn pseudonyms(name: &str, id: Option<AccountId>) -> Vec<String> {
	let mut found = vec![crate::log_id::account(name), crate::log_id::legacy(name)];
	found.extend(id.map(|id| crate::log_id::of(&id)));
	if is_pseudonym(name) {
		found.push(name.to_string());
	}
	found
}

/// Whether `text` is `acct-` and as many hexadecimal digits as the
/// pseudonymizer writes: 12 for a name, 32 for an identifier.
fn is_pseudonym(text: &str) -> bool {
	text.strip_prefix("acct-").is_some_and(|digits| {
		matches!(digits.len(), 12 | 32)
			&& digits
				.bytes()
				.all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
	})
}

/// A value with surrounding space removed; an empty one is not given.
fn named(value: Option<&str>) -> Option<&str> {
	value.map(str::trim).filter(|value| !value.is_empty())
}

impl Selection {
	/// Check `request`, with `today` in days after 1970-01-01 and `id_of`
	/// the identifier an account name holds.
	pub(crate) fn new(
		request: &Request,
		today: u64,
		id_of: impl FnOnce(&str) -> Option<AccountId>,
	) -> Result<Self, Invalid> {
		let invalid = |field, out_of_range, message| Invalid {
			field,
			out_of_range,
			message,
		};
		let limit = request.limit.unwrap_or(DEFAULT_LIMIT);
		if limit == 0 {
			return Err(invalid("limit", true, "limit must be at least 1"));
		}
		let cursor = match named(request.cursor.as_deref()) {
			Some(text) => Some(
				Cursor::parse(text)
					.ok_or_else(|| invalid("cursor", false, "cursor is not one of this listing"))?,
			),
			None => None,
		};
		let to = match named(request.to.as_deref()) {
			Some(text) => day_number(text)
				.ok_or_else(|| invalid("to", false, "to is not a date as YYYY-MM-DD"))?,
			None => today,
		};
		let from = match named(request.from.as_deref()) {
			Some(text) => Some(
				day_number(text)
					.ok_or_else(|| invalid("from", false, "from is not a date as YYYY-MM-DD"))?,
			),
			None => None,
		};
		if from.is_some_and(|from| from > to) {
			return Err(invalid(
				"from",
				true,
				"from is after to: the period runs backwards",
			));
		}
		if from.is_some_and(|from| to - from > u64::from(AUDIT_MAX_KEEP_DAYS)) {
			return Err(invalid(
				"from",
				true,
				"the period is longer than the log can be kept",
			));
		}
		Ok(Self {
			event: named(request.event.as_deref()).map(str::to_string),
			key: named(request.key.as_deref()).map(str::to_string),
			accounts: named(request.account.as_deref()).map(|name| pseudonyms(name, id_of(name))),
			domain: named(request.domain.as_deref()).map(str::to_string),
			from,
			to,
			limit: limit.min(MAX_LIMIT),
			cursor,
			end: None,
		})
	}

	fn matches(&self, event: &Map<String, Value>) -> bool {
		let text = |name: &str| event.get(name).and_then(Value::as_str);
		self.event
			.as_deref()
			.is_none_or(|wanted| text("event") == Some(wanted))
			&& self
				.key
				.as_deref()
				.is_none_or(|wanted| text("key") == Some(wanted))
			&& self.accounts.as_ref().is_none_or(|wanted| {
				text("account").is_some_and(|held| wanted.iter().any(|one| one == held))
			})
			&& self.domain.as_deref().is_none_or(|wanted| {
				domains(event)
					.iter()
					.any(|held| held.eq_ignore_ascii_case(wanted))
			})
	}
}

/// The domains of `event`: `domain` holds one, or a list of them.
pub(crate) fn domains(event: &Map<String, Value>) -> Vec<&str> {
	match event.get("domain") {
		Some(Value::String(domain)) => vec![domain],
		Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
		_ => Vec::new(),
	}
}

/// One page of the log.
#[derive(Debug, Default)]
pub(crate) struct Page {
	/// The events, newest first, as they are stored.
	pub(crate) events: Vec<Value>,
	/// Where to go on from, when the page stopped before the end.
	pub(crate) next: Option<String>,
	/// The lines read that are not a JSON object.
	pub(crate) skipped: u64,
}

/// The days that have a file, in no order.
fn filed(data_dir: &Path) -> io::Result<Vec<u64>> {
	let entries = match rooted::read_dir(data_dir, data_dir.join(FOLDER)) {
		Ok(entries) => entries,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	Ok(entries
		.flatten()
		.filter_map(|entry| {
			let name = entry.file_name().into_string().ok()?;
			day_number(name.strip_suffix(".jsonl")?)
		})
		.collect())
}

/// Where the log under `data_dir` ends now.
pub(crate) fn end(data_dir: &Path) -> io::Result<End> {
	// A day that begins once the folder is listed is past the end.
	let Some(day) = filed(data_dir)?.into_iter().max() else {
		return Ok(End::default());
	};
	let length = |day| match rooted::open(data_dir, data_dir.join(FOLDER).join(file_name(day))) {
		Ok(file) => Ok(file.metadata()?.len()),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
		Err(error) => Err(error),
	};
	Ok(End {
		day,
		length: length(day)?,
		before: match day.checked_sub(1) {
			Some(before) => length(before)?,
			None => 0,
		},
	})
}

/// The days of the selection that have a file, newest first.
fn days(data_dir: &Path, selection: &Selection) -> io::Result<Vec<u64>> {
	let mut days: Vec<u64> = filed(data_dir)?
		.into_iter()
		.filter(|day| {
			*day <= selection.to
				&& selection.from.is_none_or(|from| *day >= from)
				&& selection.cursor.is_none_or(|cursor| *day <= cursor.day)
				&& selection.end.is_none_or(|end| end.of(*day) > 0)
		})
		.collect();
	days.sort_unstable_by(|a, b| b.cmp(a));
	Ok(days)
}

/// One page of the events under `data_dir` that pass `selection` and that
/// `visible` admits.
pub(crate) fn page(
	data_dir: &Path,
	selection: &Selection,
	visible: impl Fn(&Map<String, Value>) -> bool,
) -> io::Result<Page> {
	let mut page = Page::default();
	let mut budget = MAX_SCAN;
	let mut buffer = Vec::new();
	let days = days(data_dir, selection)?;
	for (position, &day) in days.iter().enumerate() {
		let path = data_dir.join(FOLDER).join(file_name(day));
		let file = match rooted::open(data_dir, &path) {
			Ok(file) => file,
			// Pruned since the folder was listed.
			Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
			Err(error) => return Err(error),
		};
		let mut length = file.metadata()?.len();
		if let Some(end) = selection.end {
			length = length.min(end.of(day));
		}
		let mut end = match selection.cursor {
			Some(cursor) if cursor.day == day => cursor.offset.min(length),
			_ => length,
		};
		// At the end of the file a line may still be being written.
		let mut tail = end == length;
		while end > 0 {
			if budget < CHUNK {
				page.next = Some(Cursor { day, offset: end }.encode());
				return Ok(page);
			}
			let start = end.saturating_sub(CHUNK);
			let size = usize::try_from(end - start).map_err(io::Error::other)?;
			buffer.resize(size, 0);
			file.read_exact_at(&mut buffer, start)?;
			budget -= end - start;
			// Unless the window starts the file, its first line may have
			// begun before it, and is left for the next one.
			let first = if start == 0 {
				0
			} else {
				buffer
					.iter()
					.position(|byte| *byte == b'\n')
					.map_or(size, |at| at + 1)
			};
			if first == size {
				// Longer than a window: not a line this log wrote.
				page.skipped += 1;
				end = start;
				tail = false;
				continue;
			}
			let mut stop = size;
			while stop > first {
				let ended = buffer[stop - 1] == b'\n';
				let body = if ended { stop - 1 } else { stop };
				let begin = buffer[first..body]
					.iter()
					.rposition(|byte| *byte == b'\n')
					.map_or(first, |at| first + at + 1);
				let unfinished = tail && !ended && stop == size;
				stop = begin;
				if unfinished || begin == body {
					continue;
				}
				match serde_json::from_slice::<Map<String, Value>>(&buffer[begin..body]) {
					Ok(event) => {
						if selection.matches(&event) && visible(&event) {
							page.events.push(Value::Object(event));
						}
					}
					Err(_) => page.skipped += 1,
				}
				if page.events.len() == selection.limit {
					let offset = start + u64::try_from(begin).map_err(io::Error::other)?;
					if offset > 0 || position + 1 < days.len() {
						page.next = Some(Cursor { day, offset }.encode());
					}
					return Ok(page);
				}
			}
			tail = false;
			end = start + u64::try_from(first).map_err(io::Error::other)?;
		}
	}
	Ok(page)
}
