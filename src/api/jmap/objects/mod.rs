//! JMAP object builders: turn stored messages and mailboxes into JMAP
//! Mailbox and Email JSON objects (RFC 8621).

use std::collections::HashMap;

use serde_json::{Value, json};

use super::address_tokenizer::{find_angle_addr, split_top_level};
use crate::imap::threads::Threads;
use crate::util::encoded_word;
use crate::util::fs_walk::rooted_write;
pub(super) use crate::util::header::header_value;
use crate::util::header::sanitize_header_value;
use crate::util::path_component::{MessageExt, message_file};
use message_ids::message_ids;

pub(super) mod message_ids;
pub(crate) mod mime;

#[cfg(test)]
mod tests;

/// One RFC 5322 address (`"name" <email>` or `<email>`) built from a JMAP
/// address object. The name, when present, is sanitized and then encoded
/// so the stored header is pure ASCII even when the client sent non-ASCII
/// characters. The email is sanitized too, although RFC 5322 already
/// restricts it to ASCII; this keeps the header-injection guard uniform.
pub(super) fn render_address(addr: &Value) -> Option<String> {
	let email = addr.get("email").and_then(Value::as_str)?;
	let sanitized_email = sanitize_header_value(email);
	if sanitized_email.is_empty() {
		return None;
	}
	let name = addr
		.get("name")
		.and_then(Value::as_str)
		.map(str::trim)
		.filter(|n| !n.is_empty());
	Some(crate::compose::mailbox(
		name.map(sanitize_header_value).as_deref(),
		&sanitized_email,
	))
}

/// Whether a message that was not read from any mailbox may exist all the
/// same: a mailbox holds its file, or cannot be looked into to tell, or the
/// mailboxes cannot all be listed. The client is then told of a failure, never
/// that the message is not there.
pub(super) fn may_exist<'a>(
	data_dir: &std::path::Path,
	account: &str,
	ids: impl IntoIterator<Item = &'a str>,
) -> bool {
	let ids: Vec<uuid::Uuid> = ids
		.into_iter()
		.filter_map(|id| uuid::Uuid::parse_str(id).ok())
		.collect();
	if ids.is_empty() {
		return false;
	}
	let listing = crate::imap::mailbox::list_checked(data_dir, account);
	if listing.error.is_some() {
		return true;
	}
	listing
		.names
		.iter()
		.filter_map(|mailbox| crate::imap::mailbox::mailbox_dir(data_dir, account, mailbox))
		.any(|dir| {
			ids.iter().any(|&id| {
				message_file(&dir, id, MessageExt::Eml)
					.and_then(|path| rooted_write::metadata(data_dir, &path))
					.map_or_else(
						|error| error.kind() != std::io::ErrorKind::NotFound,
						|_| true,
					)
			})
		})
}

/// Raw (plaintext) bytes of a stored message by id, searching the account's
/// mailboxes and decoding the at-rest envelope through `crypto`.
pub(super) fn find_email_raw(
	data_dir: &std::path::Path,
	account: &str,
	id: &str,
	crypto: &crate::storage::MessageCrypto,
) -> Option<Vec<u8>> {
	let uuid = uuid::Uuid::parse_str(id).ok()?;
	for mailbox in crate::imap::mailbox::list(data_dir, account) {
		let Ok(snapshot) =
			crate::imap::mailbox::Snapshot::open(data_dir, account, &mailbox, crypto)
		else {
			continue;
		};
		if let Some(message) = snapshot.messages().find(|m| m.id() == uuid) {
			return snapshot.read(message).ok();
		}
	}
	None
}

/// The Email objects of `requested`, in the same order: `None` for an id no
/// mailbox of the account holds. Each mailbox is opened once for the whole
/// list, and an id that several mailboxes hold is answered from the first one
/// listed. The body octets of all the objects share one budget, that of this
/// call. A repeated id is built once and its answer copied into each place
/// that asks for it, so it is charged once and every copy is the same.
pub(super) fn find_emails(
	data_dir: &std::path::Path,
	account: &str,
	requested: &[String],
	crypto: &crate::storage::MessageCrypto,
	args: &Value,
) -> Vec<Option<Value>> {
	let mut answers: Vec<Option<Value>> = vec![None; requested.len()];
	// Per message id, the distinct id texts asked for it, each with its places.
	let mut places: HashMap<uuid::Uuid, Vec<(&str, Vec<usize>)>> = HashMap::new();
	for (place, id) in requested.iter().enumerate() {
		let Ok(uuid) = uuid::Uuid::parse_str(id) else {
			continue;
		};
		let texts = places.entry(uuid).or_default();
		match texts.iter_mut().find(|(text, _)| *text == id.as_str()) {
			Some((_, list)) => list.push(place),
			None => texts.push((id.as_str(), vec![place])),
		}
	}
	let mut budget = mime::MAX_BODY_OCTETS_PER_CALL;
	for mailbox in crate::imap::mailbox::list(data_dir, account) {
		if places.is_empty() {
			break;
		}
		let Ok(snapshot) =
			crate::imap::mailbox::Snapshot::open(data_dir, account, &mailbox, crypto)
		else {
			continue;
		};
		for message in snapshot.messages() {
			// Removing the id makes the first mailbox listed the one that answers it.
			let Some(texts) = places.remove(&message.id()) else {
				continue;
			};
			let raw = snapshot.read(message).unwrap_or_default();
			for (text, wanted) in texts {
				let object = email_object(text, &mailbox, message, &raw, args, &mut budget);
				for place in wanted {
					answers[place] = Some(object.clone());
				}
			}
		}
	}
	answers
}

/// The Email properties that come from the MIME tree.
const BODY_PROPERTIES: &[&str] = &[
	"bodyStructure",
	"bodyValues",
	"textBody",
	"htmlBody",
	"attachments",
	"hasAttachment",
	"preview",
];

/// Whether the request needs the MIME tree: it names one of the body
/// properties, or it names no properties at all and so asks for every one.
fn needs_body(args: &Value) -> bool {
	args.get("properties")
		.and_then(Value::as_array)
		.is_none_or(|names| {
			names.iter().any(|name| {
				name.as_str()
					.is_some_and(|name| BODY_PROPERTIES.contains(&name))
			})
		})
}

/// Build a JMAP Email object from a message and its raw bytes, without its
/// `threadId`: the caller adds the saved one. The MIME tree and the body
/// properties are built only when [`needs_body`] asks for them. `budget` is
/// the body octets the calling request has left for its values.
pub(super) fn email_object(
	id: &str,
	mailbox: &str,
	message: &crate::imap::mailbox::MessageRef,
	raw: &[u8],
	args: &Value,
	budget: &mut usize,
) -> Value {
	let headers = String::from_utf8_lossy(raw);
	let header = |name: &str| header_value(&headers, name);
	let mime = if needs_body(args) {
		mime::email_body(id, raw, args, budget)
	} else {
		Value::Null
	};

	let mut keywords = serde_json::Map::new();
	for flag in &message.flags {
		if let Some(keyword) = jmap_keyword(flag) {
			keywords.insert(keyword, Value::Bool(true));
		}
	}

	let mut email = json!({
		"id": id,
		"blobId": id,
		"mailboxIds": { mailbox: true },
		"keywords": keywords,
		"size": message.size,
		"receivedAt": unix_to_utc(message.internal_date),
		"subject": header("subject").map(|s| encoded_word_decode_subject(&s)),
		"from": address_list(header("from").as_deref()),
		"to": address_list(header("to").as_deref()),
		"cc": address_list(header("cc").as_deref()),
		"bcc": address_list(header("bcc").as_deref()),
		"replyTo": address_list(header("reply-to").as_deref()),
		"sender": address_list(header("sender").as_deref()),
		"messageId": message_ids(header("message-id").as_deref()),
		"inReplyTo": message_ids(header("in-reply-to").as_deref()),
		"references": message_ids(header("references").as_deref()),
	});
	// Move the bounded MIME tree without recursively serializing it again.
	if let (Some(email), Value::Object(mime)) = (email.as_object_mut(), mime) {
		email.extend(mime);
	}
	email
}

/// Decode the `Subject:` for a JMAP `Email/subject` value. `Subject:` is a
/// single unstructured header, so the entire value goes through
/// [`encoded_word::decode`] in one pass.
fn encoded_word_decode_subject(value: &str) -> String {
	encoded_word::decode(value)
}

/// A JMAP address list `[{name, email}]` from a header value. The parser
/// is address-list aware: a top-level comma separates addresses, but commas
/// inside `<...>`, inside a quoted-string, or inside a `=?...?=` encoded
/// word do not. Decoding the display name happens AFTER the split, so an
/// encoded-word that decodes to a value containing `<`, `>`, CR or LF
/// cannot inject a second address (the byte it expands to is data, never a
/// delimiter).
pub(super) fn address_list(value: Option<&str>) -> Value {
	match value {
		Some(v) => {
			let parsed = parse_address_list(v);
			Value::Array(parsed.into_iter().map(jmap_address).collect())
		}
		None => Value::Null,
	}
}

fn jmap_address(parsed: ParsedAddress) -> Value {
	let name = match parsed.name {
		Some(name) => {
			// Decoding happens AFTER the address-list split: an encoded-word
			// whose payload contains `<`, `>`, `,` or CR/LF cannot inject a
			// second address because the parser only saw the raw bytes.
			let decoded = decode_display_name(&name);
			let trimmed = decoded.trim();
			if trimmed.is_empty() {
				Value::Null
			} else {
				Value::String(trimmed.to_string())
			}
		}
		None => Value::Null,
	};
	json!({ "name": name, "email": parsed.email })
}

fn decode_display_name(name: &str) -> String {
	if let Some(quoted) = name.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
		let mut decoded = String::with_capacity(quoted.len());
		let mut chars = quoted.chars();
		while let Some(c) = chars.next() {
			if c == '\\' {
				if let Some(escaped) = chars.next() {
					decoded.push(escaped);
				}
			} else {
				decoded.push(c);
			}
		}
		decoded
	} else {
		encoded_word::decode(name)
	}
}

/// One parsed address from an RFC 5322 address-list header value.
struct ParsedAddress {
	name: Option<String>,
	email: String,
}

/// Split a header value into individual addresses at top-level commas,
/// then peel off the angle-addr (the `<...>` portion, which holds the
/// actual email) and the leading phrase (the display name). The
/// tokenizer that splits at top-level commas and locates the
/// angle-addr lives in [`super::address_tokenizer`] so the parser and
/// its work counter can evolve independently.
/// The email of every address in an address-list header value.
pub(super) fn header_emails(value: &str) -> Vec<String> {
	parse_address_list(value)
		.into_iter()
		.map(|address| address.email)
		.collect()
}

fn parse_address_list(value: &str) -> Vec<ParsedAddress> {
	let parts = split_top_level(value, ',');
	parts
		.into_iter()
		.map(|raw| parse_address(&raw))
		.filter(|addr| !addr.email.is_empty())
		.collect()
}

// One address: extract the angle-addr email if present, otherwise treat
// the whole value as the email. Everything before the last `<` is the
// display name, when an angle-addr was found.
fn parse_address(raw: &str) -> ParsedAddress {
	let trimmed = raw.trim();
	if let Some((open, close)) = find_angle_addr(trimmed) {
		let email = trimmed[open + 1..close].trim().to_string();
		let name = trimmed[..open].trim().to_string();
		return ParsedAddress {
			name: (!name.is_empty()).then_some(name),
			email,
		};
	}
	ParsedAddress {
		name: None,
		email: trimmed.to_string(),
	}
}

/// Map an IMAP flag to its JMAP keyword (RFC 8621 §4.1.1).
///
/// The four system flags map to the matching JMAP keywords. Any
/// user-defined keyword is rendered as its own `$keyword` token so
/// custom flags survive the Email/get round-trip. `\Deleted` is
/// intentionally not mapped (JMAP uses a separate `isDeleted` boolean).
pub(super) fn jmap_keyword(flag: &crate::imap::mailbox::Flag) -> Option<String> {
	use crate::imap::mailbox::Flag;
	match flag {
		Flag::Seen => Some("$seen".to_string()),
		Flag::Answered => Some("$answered".to_string()),
		Flag::Flagged => Some("$flagged".to_string()),
		Flag::Draft => Some("$draft".to_string()),
		Flag::Deleted => None,
		Flag::Keyword(keyword) => Some(keyword.as_str().to_string()),
	}
}

/// Format a `SystemTime` as a JMAP UTCDate (`YYYY-MM-DDThh:mm:ssZ`).
pub(super) fn unix_to_utc(time: std::time::SystemTime) -> String {
	let secs = time
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0);
	let days = (secs / 86_400) as i64;
	let (h, mi, s) = ((secs % 86_400) / 3600, (secs % 3600) / 60, secs % 60);
	let z = days + 719_468;
	let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
	let doe = z - era * 146_097;
	let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let day = doy - (153 * mp + 2) / 5 + 1;
	let month = if mp < 10 { mp + 3 } else { mp - 9 };
	let year = yoe + era * 400 + i64::from(month <= 2);
	format!("{year:04}-{month:02}-{day:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// The JMAP body properties of `raw` with every body value fetched.
/// Entry point for the MIME fuzz target.
pub(crate) fn email_body_for_fuzzing(raw: &[u8]) -> Value {
	let mut budget = mime::MAX_BODY_OCTETS_PER_CALL;
	mime::email_body(
		"m",
		raw,
		&serde_json::json!({ "fetchAllBodyValues": true, "maxBodyValueBytes": 4096 }),
		&mut budget,
	)
}

/// One JMAP Mailbox object (RFC 8621 §2): `name` is the last level of the
/// stored name, for people, and `parentId` the id of the mailbox above it.
pub(super) fn mailbox_object(
	data_dir: &std::path::Path,
	account: &str,
	name: &str,
	parent_id: Option<&str>,
	crypto: &crate::storage::MessageCrypto,
	threads: &Threads,
) -> Value {
	let (total, unread, total_threads, unread_threads) =
		crate::imap::mailbox::Snapshot::open(data_dir, account, name, crypto)
			.map(|snapshot| {
				let mut all = std::collections::HashSet::new();
				let mut unread_threads = std::collections::HashSet::new();
				let mut unread = 0usize;
				for message in snapshot.messages() {
					// An email with no thread known counts alone.
					let thread = threads.of(message.id()).unwrap_or(message.id());
					all.insert(thread);
					if !message.flags.contains(&crate::imap::mailbox::Flag::Seen) {
						unread += 1;
						unread_threads.insert(thread);
					}
				}
				(snapshot.len(), unread, all.len(), unread_threads.len())
			})
			.unwrap_or((0, 0, 0, 0));
	json!({
		"id": name,
		"name": crate::util::mailbox_path::display_leaf(name),
		"parentId": parent_id,
		"role": mailbox_role(name),
		"sortOrder": 0,
		"totalEmails": total,
		"unreadEmails": unread,
		"totalThreads": total_threads,
		"unreadThreads": unread_threads,
		"isSubscribed": true,
		"myRights": {
			"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true,
			"maySetSeen": true, "maySetKeywords": true, "mayCreateChild": true,
			"mayRename": false, "mayDelete": false, "maySubmit": true,
		},
	})
}

/// Map a mailbox name to a JMAP role (RFC 8621 §2), or null.
pub(super) fn mailbox_role(name: &str) -> Option<&'static str> {
	match name.to_ascii_lowercase().as_str() {
		"inbox" => Some("inbox"),
		"sent" => Some("sent"),
		"drafts" => Some("drafts"),
		"junk" | "spam" | "rejects" => Some("junk"),
		"trash" => Some("trash"),
		"archive" => Some("archive"),
		_ => None,
	}
}
