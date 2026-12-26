//! IMAP FETCH response generation and Seen transitions.

use super::super::command::{FetchSection, SectionKind, SequenceSet};
use super::helpers::format_internaldate;
use super::mailbox::{Flag, render_flags};
use super::state::State;
use super::{FetchItem, Output, Session};

pub(super) mod store;

impl Session {
	pub(super) fn fetch(
		&mut self,
		tag: &str,
		sequence: &SequenceSet,
		items: &[FetchItem],
		uid: bool,
		changed_since: Option<u64>,
		vanished: bool,
	) -> Output {
		let uidonly = self.uidonly;
		let response_limit = self.fetch_response_limit;
		// Capture the SEARCHRES `$` set before the immutable borrow of
		// `self.state`. The set is keyed by UID; the resolver maps through
		// the snapshot to current seqnos (non-UID) or returns UIDs directly
		// (UID commands). Expunged messages drop out automatically per
		// RFC 5182 §2.1.
		let saved_search = self.saved_search.clone();
		let State::Selected {
			snapshot,
			read_only,
			..
		} = &mut self.state
		else {
			return Output::text(format!("{tag} BAD no mailbox selected\r\n"));
		};
		let saved = match saved_search.as_ref() {
			Some(saved) if saved.are_uids == uid => {
				if uid {
					saved.uids.clone()
				} else {
					SequenceSet::saved_sequence_numbers(
						&saved.uids,
						snapshot.messages().map(|message| message.uid),
					)
				}
			}
			_ => Vec::new(),
		};

		let total = snapshot.max_identifier(false);
		let maximum = snapshot.max_identifier(uid);
		let mut bytes = Vec::new();
		// QRESYNC VANISHED: report UIDs expunged since CHANGEDSINCE before FETCHes.
		if let (true, Some(since)) = (vanished, changed_since) {
			let uids = snapshot.vanished_since(since);
			if !uids.is_empty() {
				let line = format!(
					"* VANISHED (EARLIER) {}\r\n",
					super::commands::codes::uid_set(&uids)
				);
				bytes.extend_from_slice(line.as_bytes());
			}
		}
		let mut answered = 0usize;
		for sequence_number in 1..=total {
			let Some(message) = snapshot.by_sequence(sequence_number) else {
				continue;
			};
			let selector = if uid { message.uid } else { sequence_number };
			if !sequence.contains(selector, maximum, &saved) {
				continue;
			}
			// CONDSTORE CHANGEDSINCE: skip messages not changed since `n`.
			if changed_since.is_some_and(|since| message.modseq <= since) {
				continue;
			}
			// The answer is built in memory: past the cap the client is told to
			// ask for the rest in another command. The first message is always
			// sent, whatever its size.
			if answered > 0 && bytes.len() >= response_limit {
				return refused(
					bytes,
					tag,
					"FETCH answer too large, fetch the remaining messages in another command",
				);
			}
			answered += 1;

			let seen_changed =
				!*read_only && items.iter().any(sets_seen) && !message.flags.contains(&Flag::Seen);
			// Whether this FETCH itself put \Seen on disk, which is what a refused
			// answer takes back. A \Seen another session already set is not taken.
			let seen_added = if seen_changed {
				match snapshot.update_flags(sequence_number, None, with_seen) {
					Ok(update) => update.changed(),
					Err(_) => {
						return Output::text(format!(
							"{tag} NO [SERVERBUG] cannot store flags\r\n"
						));
					}
				}
			} else {
				false
			};
			let Some(message) = snapshot.by_sequence(sequence_number) else {
				continue;
			};
			let needs_data = items.iter().any(|item| {
				matches!(
					item,
					FetchItem::Preview
						| FetchItem::Body
						| FetchItem::Binary
						| FetchItem::BinarySize
						| FetchItem::Envelope
						| FetchItem::Structure { .. }
						| FetchItem::Section(_)
						| FetchItem::Rfc822
						| FetchItem::Rfc822Header
						| FetchItem::Rfc822Text
				)
			});
			let data = if needs_data {
				match snapshot.read(message) {
					Ok(data) => data,
					Err(_) => {
						return Output::text(format!(
							"{tag} NO [SERVERBUG] message unavailable\r\n"
						));
					}
				}
			} else {
				Vec::new()
			};
			let parsed = needs_data.then(|| crate::imap::fetch::parse(&data));
			// PREVIEW parses the message, so it is built once for all its items.
			let mut preview: Option<String> = None;

			// The items of one message are held together, and a command may
			// name an item any number of times: they have a cap of their own,
			// with room for the whole of one large message.
			let item_budget = response_limit.max(data.len().saturating_add(ITEM_ALLOWANCE));
			let mut held = 0usize;
			let mut over_budget = false;
			let mut parts: Vec<Vec<u8>> = Vec::new();
			for item in items {
				let before = parts.len();
				match item {
					// UIDONLY: the UID leads the UIDFETCH response, so the
					// redundant UID data item is omitted (RFC 9586).
					FetchItem::Uid if uidonly => {}
					FetchItem::Flags => {
						parts.push(format!("FLAGS {}", render_flags(&message.flags)).into_bytes());
					}
					FetchItem::Uid => {
						parts.push(format!("UID {}", message.uid).into_bytes());
					}
					FetchItem::Rfc822Size => {
						parts.push(format!("RFC822.SIZE {}", message.size).into_bytes());
					}
					FetchItem::InternalDate => {
						let dt = crate::imap::internal_date::format(
							message.internal_date,
							message.internal_zone,
						);
						parts.push(format!("INTERNALDATE \"{dt}\"").into_bytes());
					}
					FetchItem::ModSeq => {
						parts.push(format!("MODSEQ ({})", message.modseq).into_bytes());
					}
					// OBJECTID (RFC 8474): the stable message UUID; each message is
					// its own singleton thread, so THREADID equals EMAILID.
					FetchItem::EmailId => {
						parts.push(format!("EMAILID ({})", message.id()).into_bytes());
					}
					FetchItem::ThreadId => {
						parts.push(format!("THREADID ({})", message.id()).into_bytes());
					}
					// SAVEDATE (RFC 8514): mailbox save time (the file mtime).
					FetchItem::SaveDate => {
						let dt = format_internaldate(message.internal_date);
						parts.push(format!("SAVEDATE \"{dt}\"").into_bytes());
					}
					FetchItem::Preview => {
						let text = preview.get_or_insert_with(|| preview_text(&data));
						parts.push(format!("PREVIEW \"{text}\"").into_bytes());
					}
					_ => {
						if let Some(parsed) = &parsed {
							match data_item(item, parsed, &data) {
								Ok(part) => parts.push(part),
								Err(()) => {
									return Output::text(format!(
										"{tag} NO [UNKNOWN-CTE] cannot decode body section\r\n"
									));
								}
							}
						}
					}
				}
				held = parts[before..]
					.iter()
					.fold(held, |total, part| total.saturating_add(part.len()));
				if held > item_budget {
					over_budget = true;
					break;
				}
			}
			if over_budget {
				// Nothing of this message is sent, so it stays unread.
				if seen_added
					&& snapshot
						.update_flags(sequence_number, None, without_seen)
						.is_err()
				{
					return Output::text(format!("{tag} NO [SERVERBUG] cannot store flags\r\n"));
				}
				return refused(
					bytes,
					tag,
					"FETCH asks for too much of one message, ask for fewer items",
				);
			}

			if seen_changed && !items.contains(&FetchItem::Flags) {
				parts.push(format!("FLAGS {}", render_flags(&message.flags)).into_bytes());
			}

			let header = if uidonly {
				format!("* UIDFETCH {} (", message.uid)
			} else {
				format!("* {sequence_number} FETCH (")
			};
			bytes.extend_from_slice(header.as_bytes());
			for (index, part) in parts.iter().enumerate() {
				if index > 0 {
					bytes.push(b' ');
				}
				bytes.extend_from_slice(part);
			}
			bytes.extend_from_slice(b")\r\n");
		}
		bytes.extend_from_slice(format!("{tag} OK FETCH completed\r\n").as_bytes());
		Output {
			bytes,
			close: false,
			collect_literal: None,
			literal_trailer: b"\r\n",
			discard_literal: None,
			idle: false,
			upgrade_tls: false,
			compress: false,
			collect_auth: false,
		}
	}
}

/// Octets the items of one message may take beyond the message itself.
const ITEM_ALLOWANCE: usize = 64 * 1024;

/// The complete responses built so far, followed by `NO [LIMIT]`.
fn refused(mut bytes: Vec<u8>, tag: &str, why: &str) -> Output {
	bytes.extend_from_slice(format!("{tag} NO [LIMIT] {why}\r\n").as_bytes());
	Output {
		bytes,
		..Output::text(String::new())
	}
}

/// The flags `current` holds, with \Seen added.
fn with_seen(current: &[Flag]) -> Vec<Flag> {
	let mut flags = current.to_vec();
	if !flags.contains(&Flag::Seen) {
		flags.push(Flag::Seen);
	}
	flags
}

/// The flags `current` holds, without \Seen.
fn without_seen(current: &[Flag]) -> Vec<Flag> {
	current
		.iter()
		.filter(|flag| **flag != Flag::Seen)
		.cloned()
		.collect()
}

fn sets_seen(item: &FetchItem) -> bool {
	matches!(
		item,
		FetchItem::Body | FetchItem::Binary | FetchItem::Rfc822 | FetchItem::Rfc822Text
	) || matches!(item, FetchItem::Section(section) if !section.peek && !section.size)
}

fn data_item(
	item: &FetchItem,
	parsed: &crate::imap::fetch::ParsedMessage<'_>,
	raw: &[u8],
) -> Result<Vec<u8>, ()> {
	use crate::imap::fetch::{bodystructure, envelope, section};
	match item {
		FetchItem::Envelope => {
			let mut out = b"ENVELOPE ".to_vec();
			out.extend(envelope::render(parsed, 0));
			Ok(out)
		}
		FetchItem::Structure { extensions } => {
			let mut out = if *extensions {
				b"BODYSTRUCTURE ".to_vec()
			} else {
				b"BODY ".to_vec()
			};
			out.extend(bodystructure::render(parsed, 0, *extensions));
			Ok(out)
		}
		FetchItem::Body | FetchItem::Rfc822 => {
			let label = if matches!(item, FetchItem::Rfc822) {
				"RFC822"
			} else {
				"BODY[]"
			};
			let mut out = format!("{label} {{{}}}\r\n", raw.len()).into_bytes();
			out.extend_from_slice(raw);
			Ok(out)
		}
		FetchItem::Rfc822Header | FetchItem::Rfc822Text => {
			let header = matches!(item, FetchItem::Rfc822Header);
			section::render_label(
				parsed,
				&FetchSection {
					path: Vec::new(),
					kind: if header {
						SectionKind::Header
					} else {
						SectionKind::Text
					},
					partial: None,
					peek: header,
					binary: false,
					size: false,
				},
				if header {
					"RFC822.HEADER"
				} else {
					"RFC822.TEXT"
				},
			)
		}
		FetchItem::Section(value) => section::render(parsed, value),
		FetchItem::Binary | FetchItem::BinarySize => section::render(
			parsed,
			&FetchSection {
				path: Vec::new(),
				kind: SectionKind::Entire,
				partial: None,
				peek: false,
				binary: true,
				size: matches!(item, FetchItem::BinarySize),
			},
		),
		_ => unreachable!("metadata items are rendered without message content"),
	}
}

/// Maximum characters in a PREVIEW snippet (RFC 8970 recommends ~200).
const PREVIEW_LEN: usize = 200;

/// Build a short PREVIEW snippet (RFC 8970) from the decoded JMAP preview,
/// collapse whitespace, and truncate. Quotes and backslashes are escaped so
/// the result is a valid IMAP quoted string.
fn preview_text(raw: &[u8]) -> String {
	let body = crate::api::jmap::objects::mime::preview_of(raw);

	let mut preview = String::with_capacity(PREVIEW_LEN);
	let mut last_was_space = false;
	for ch in body.chars() {
		if preview.chars().count() >= PREVIEW_LEN {
			break;
		}
		if ch.is_whitespace() {
			if !last_was_space && !preview.is_empty() {
				preview.push(' ');
				last_was_space = true;
			}
		} else if ch == '"' || ch == '\\' {
			preview.push('\\');
			preview.push(ch);
			last_was_space = false;
		} else if !ch.is_control() {
			preview.push(ch);
			last_was_space = false;
		}
	}
	preview.trim_end().to_string()
}
