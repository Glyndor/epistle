//! MIME part metadata and transfer-decoded octets for JMAP.

use std::{borrow::Cow, collections::HashMap};

use mail_parser::{Message, MessageParser, MessagePart, PartFlags};
use serde_json::{Value, json};

use crate::util::mail_parser::MAX_PARTS;

const DEFAULT_PROPERTIES: &[&str] = &[
	"partId",
	"blobId",
	"size",
	"name",
	"type",
	"charset",
	"disposition",
	"cid",
	"language",
	"location",
];

mod body;

mod values;

pub(super) use values::MAX_BODY_OCTETS_PER_CALL;

const MAX_MIME_DEPTH: usize = 64;

#[cfg(test)]
thread_local! {
	/// Tree nodes built on this thread, read by the work tests.
	static BUILT_PARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Tree nodes built on this thread since the last call, and the count reset.
#[cfg(test)]
pub(super) fn take_built_parts() -> usize {
	BUILT_PARTS.with(|built| built.replace(0))
}

fn parse(raw: &[u8]) -> Option<Message<'_>> {
	// The JMAP walks below stop at `MAX_MIME_DEPTH` and keep attached messages
	// opaque, so the reader need not nest further (twice the budget plus the
	// root, as one level of theirs can cross a message root and a multipart
	// edge); unbounded, a message nested a hundred thousand deep takes about a
	// minute to parse. Past `MAX_PARTS` the parser stops and flags the part
	// that holds the rest of the message, which the walks show as one leaf
	// (see `holds_rest`), so no octet is lost.
	MessageParser::default()
		.max_depth(2 * MAX_MIME_DEPTH + 2)
		.max_parts(MAX_PARTS)
		.parse(raw)
}

/// Whether a part is one the walks keep as an opaque leaf: past the depth
/// budget, or a part that holds the rest of the message and has no parts
/// before the cut (see [`holds_tail`] for the multipart that has them).
fn opaque(part: &MessagePart<'_>, depth: usize) -> bool {
	depth >= MAX_MIME_DEPTH || (holds_rest(part) && !holds_tail(part))
}

/// Whether the parser stopped at the part cap at this part, which then holds
/// the rest of the message.
fn holds_rest(part: &MessagePart<'_>) -> bool {
	part.flags().contains(PartFlags::LIMIT_REACHED)
}

/// Whether the parser stopped at the part cap inside this multipart after
/// some of its parts. The parts before the cut stay listed, and the rest of
/// the message follows the last of them as one leaf of its own.
fn holds_tail(part: &MessagePart<'_>) -> bool {
	part.is_multipart() && holds_rest(part) && part.children().next().is_some()
}

/// The octets after the last part of a holder that has parts before the cut,
/// up to the end of the message.
fn tail_octets<'a>(part: &MessagePart<'a>) -> &'a [u8] {
	let source = part.message().source_bytes();
	let start = part
		.children()
		.last()
		.map_or(0, |child| child.offset_end() as usize);
	source
		.get(start..part.offset_end() as usize)
		.unwrap_or_default()
}

/// The leaf that stands for the rest of a message after the parts of a
/// multipart holder. It takes the holder's index as its part id, which the
/// holder itself does not carry, so the octets download through that id.
fn tail_node(id: &str, part: &MessagePart<'_>, index: usize) -> Value {
	json!({
		"partId": index.to_string(),
		"blobId": format!("{id}.{index}"),
		"size": tail_octets(part).len(),
		"name": Value::Null,
		"type": "application/octet-stream",
		"charset": Value::Null,
		"disposition": Value::Null,
		"cid": Value::Null,
		"language": Value::Null,
		"location": Value::Null,
		"headers": [],
	})
}

/// The octets a leaf downloads as. A part that holds the rest of the message
/// is raw MIME, so its transfer encoding is not decoded: decoding would drop
/// the soft line breaks and trailing spaces of everything after the cut.
fn leaf_octets<'a>(part: &MessagePart<'a>) -> Cow<'a, [u8]> {
	if holds_rest(part) {
		Cow::Borrowed(part.raw_body())
	} else {
		decoded_octets(part)
	}
}

/// The JMAP body of the message `raw`. `budget` is the body octets the
/// calling `Email/get` has left for its values.
pub(super) fn email_body(id: &str, raw: &[u8], args: &Value, budget: &mut usize) -> Value {
	let Some(message) = parse(raw) else {
		return json!({"bodyStructure":null,"textBody":[],"htmlBody":[],
			"attachments":[],"hasAttachment":false,"preview":"","bodyValues":{}});
	};
	let tree = part_tree(id, &message);
	let (text, html, attachments) = body::lists(&tree);
	let preview = body::preview(&message, &text);
	let cids = body::referenced_cids(&message, &html);
	let mut result = json!({"textBody":text.iter().map(|p| project((*p).clone(),args)).collect::<Vec<_>>(),
		"htmlBody":html.iter().map(|p| project((*p).clone(),args)).collect::<Vec<_>>(),
		"attachments":attachments.iter().map(|p| project((*p).clone(),args)).collect::<Vec<_>>(),
		"hasAttachment":attachments.iter().any(|p| body::counts_as_attachment(p, &cids)),
		"preview":preview,"bodyValues":values::body_values(&message,&tree,&text,&html,args,budget)});
	result["bodyStructure"] = project(tree, args);
	result
}

/// The preview of a raw message, as JMAP shows it: the first text parts
/// decoded, HTML as text, whitespace collapsed, capped at 256 characters.
pub(crate) fn preview_of(raw: &[u8]) -> String {
	let Some(message) = parse(raw) else {
		return String::new();
	};
	let tree = part_tree("", &message);
	let (text, _, _) = body::lists(&tree);
	body::preview(&message, &text)
}

fn project(mut value: Value, args: &Value) -> Value {
	let properties = args.get("bodyProperties").and_then(Value::as_array);
	let mut pending = vec![&mut value];
	while let Some(object) = pending.pop().and_then(Value::as_object_mut) {
		object.retain(|name, _| {
			name == "subParts"
				|| properties.map_or_else(
					|| DEFAULT_PROPERTIES.contains(&name.as_str()),
					|properties| properties.iter().any(|p| p.as_str() == Some(name)),
				)
		});
		if let Some(parts) = object.get_mut("subParts").and_then(Value::as_array_mut) {
			pending.extend(parts.iter_mut());
		}
	}
	value
}

/// Only descend through multipart containers, attached messages remain leaves.
/// All subsequent body-list and value walks share this bounded structure.
fn part_tree(id: &str, message: &Message<'_>) -> Value {
	let parts: Vec<_> = message.root().parts().collect();
	#[cfg(test)]
	BUILT_PARTS.with(|built| built.set(built.get() + parts.len()));
	let indices: HashMap<_, _> = parts
		.iter()
		.enumerate()
		.map(|(i, part)| (part.id(), i))
		.collect();
	let mut nodes = vec![Value::Null; parts.len()];
	let mut pending = vec![(0, "text/plain", 0, false)];
	while let Some((index, implicit, depth, expanded)) = pending.pop() {
		let part = &parts[index];
		if expanded {
			let mut sub_parts: Vec<Value> = part
				.children()
				.filter_map(|child| indices.get(&child.id()))
				.map(|&child| nodes[child].take())
				.collect();
			if holds_tail(part) {
				sub_parts.push(tail_node(id, part, index));
			}
			nodes[index]["subParts"] = Value::Array(sub_parts);
			continue;
		}
		let node = part_metadata(id, part, index, implicit, opaque(part, depth));
		if node["type"]
			.as_str()
			.is_some_and(|t| t.starts_with("multipart/"))
		{
			let implicit = if node["type"] == "multipart/digest" {
				"message/rfc822"
			} else {
				"text/plain"
			};
			pending.push((index, implicit, depth, true));
			pending.extend(
				part.children()
					.rev()
					.filter_map(|child| indices.get(&child.id()))
					.map(|&child| (child, implicit, depth + 1, false)),
			);
		}
		nodes[index] = node;
	}
	nodes[0].take()
}

fn part_metadata(
	id: &str,
	part: &MessagePart<'_>,
	index: usize,
	implicit: &str,
	opaque: bool,
) -> Value {
	let media_type = if opaque {
		"application/octet-stream".to_owned()
	} else {
		media_type(part, implicit)
	};
	let multipart = media_type.starts_with("multipart/");
	let charset = media_type.starts_with("text/").then(|| {
		part.content_type()
			.and_then(|ct| ct.attribute("charset"))
			.unwrap_or("us-ascii")
	});
	let language = part
		.content_language()
		.map(|values| values.iter().collect::<Vec<_>>());
	json!({
		"partId": (!multipart).then(|| index.to_string()),
		"blobId": (!multipart).then(|| format!("{id}.{index}")),
		"size": if multipart { 0 } else { leaf_octets(part).len() },
		"name": part.attachment_name().map(crate::util::encoded_word::decode),
		"type": media_type,
		"charset": charset,
		"disposition": part.content_disposition().map(|ct| ct.ctype().to_ascii_lowercase()),
		"cid": part.content_id(), "language": language, "location": part.content_location(),
		"headers": raw_headers(part),
	})
}

pub(super) fn media_type(part: &MessagePart<'_>, implicit: &str) -> String {
	part.content_type().map_or_else(
		|| implicit.to_owned(),
		|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("plain")).to_ascii_lowercase(),
	)
}

/// Keep the original charset octets; text() converts them to UTF-8.
pub(super) fn decoded_octets<'a>(part: &MessagePart<'a>) -> Cow<'a, [u8]> {
	let raw = part.raw_body();
	let decoded = match part.content_transfer_encoding().map(str::trim) {
		Some(encoding) if encoding.eq_ignore_ascii_case("base64") => {
			crate::util::mail_parser::base64_decode(raw)
		}
		Some(encoding) if encoding.eq_ignore_ascii_case("quoted-printable") => {
			crate::util::mail_parser::quoted_printable_decode(raw)
		}
		_ => None,
	};
	decoded.map_or(Cow::Borrowed(raw), Cow::Owned)
}

fn raw_headers(part: &MessagePart<'_>) -> Vec<Value> {
	part.headers()
		.iter()
		.filter_map(|header| {
			let raw = part
				.message()
				.source_bytes()
				.get(header.offset_field() as usize..header.offset_end() as usize)?;
			let colon = raw.iter().position(|&b| b == b':')?;
			let value = &raw[colon + 1..];
			let value = value
				.strip_suffix(b"\r\n")
				.or_else(|| value.strip_suffix(b"\n"))
				.unwrap_or(value);
			Some(
				json!({"name":String::from_utf8_lossy(&raw[..colon]),"value":String::from_utf8_lossy(value)}),
			)
		})
		.collect()
}

/// Resolve a leaf in the same parser index space used by bodyStructure.
pub(in crate::api::jmap) fn part_blob(raw: &[u8], part_id: &str) -> Option<(String, Vec<u8>)> {
	let index = part_id.parse::<usize>().ok()?;
	if index.to_string() != part_id {
		return None;
	}
	let message = parse(raw)?;
	let parts: Vec<_> = message.root().parts().collect();
	let indices: HashMap<_, _> = parts
		.iter()
		.enumerate()
		.map(|(i, part)| (part.id(), i))
		.collect();
	let mut pending = vec![(0, "text/plain", 0)];
	while let Some((current, implicit, depth)) = pending.pop() {
		let part = parts.get(current)?;
		let media_type = if opaque(part, depth) {
			"application/octet-stream".to_owned()
		} else {
			media_type(part, implicit)
		};
		let multipart = media_type.starts_with("multipart/");
		if current == index {
			if multipart && holds_tail(part) {
				return Some((
					"application/octet-stream".to_owned(),
					tail_octets(part).to_vec(),
				));
			}
			return (!multipart).then(|| (media_type, leaf_octets(part).into_owned()));
		}
		if multipart {
			let implicit = if media_type == "multipart/digest" {
				"message/rfc822"
			} else {
				"text/plain"
			};
			pending.extend(
				part.children()
					.rev()
					.filter_map(|child| indices.get(&child.id()))
					.map(|&child| (child, implicit, depth + 1)),
			);
		}
	}
	None
}
