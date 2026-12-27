//! RFC 8621 section 4.1.4 body selection, including nested alternatives.

use std::collections::HashSet;

use mail_parser::Message;
use serde_json::Value;

type Parts<'a> = Vec<&'a Value>;

pub(super) fn lists(tree: &Value) -> (Parts<'_>, Parts<'_>, Parts<'_>) {
	let (mut text, mut html, mut attachments) = (Vec::new(), Vec::new(), Vec::new());
	parse_structure(
		std::slice::from_ref(tree),
		"mixed",
		false,
		Some(&mut text),
		Some(&mut html),
		&mut attachments,
	);
	(text, html, attachments)
}

fn inline_media(media_type: &str) -> bool {
	["image/", "audio/", "video/"]
		.iter()
		.any(|prefix| media_type.starts_with(prefix))
}

fn parse_structure<'a>(
	parts: &'a [Value],
	multipart: &str,
	in_alternative: bool,
	mut text: Option<&mut Parts<'a>>,
	mut html: Option<&mut Parts<'a>>,
	attachments: &mut Parts<'a>,
) {
	let text_length = text.as_ref().map_or(0, |v| v.len());
	let html_length = html.as_ref().map_or(0, |v| v.len());
	for (index, part) in parts.iter().enumerate() {
		let media_type = part["type"].as_str().unwrap_or("");
		let media = inline_media(media_type);
		let inline = part["disposition"] != "attachment"
			&& (media_type == "text/plain" || media_type == "text/html" || media)
			&& (index == 0 || (multipart != "related" && (media || part["name"].is_null())));
		if let Some(subtype) = media_type.strip_prefix("multipart/") {
			parse_structure(
				part["subParts"]
					.as_array()
					.map(Vec::as_slice)
					.unwrap_or_default(),
				subtype,
				in_alternative || subtype == "alternative",
				text.as_deref_mut(),
				html.as_deref_mut(),
				attachments,
			);
		} else if inline {
			if multipart == "alternative" {
				match media_type {
					"text/plain" => {
						if let Some(text) = text.as_mut() {
							text.push(part);
						}
					}
					"text/html" => {
						if let Some(html) = html.as_mut() {
							html.push(part);
						}
					}
					_ => attachments.push(part),
				}
				continue;
			}
			if in_alternative {
				if media_type == "text/plain" {
					html = None;
				}
				if media_type == "text/html" {
					text = None;
				}
			}
			if let Some(text) = text.as_mut() {
				text.push(part);
			}
			if let Some(html) = html.as_mut() {
				html.push(part);
			}
			if (text.is_none() || html.is_none()) && media {
				attachments.push(part);
			}
		} else {
			attachments.push(part);
		}
	}
	if multipart == "alternative"
		&& let (Some(text), Some(html)) = (text, html)
	{
		if text_length == text.len() && html_length != html.len() {
			text.extend_from_slice(&html[html_length..]);
		}
		if html_length == html.len() && text_length != text.len() {
			html.extend_from_slice(&text[text_length..]);
		}
	}
}

/// The preview is at most this many characters.
const PREVIEW_CHARS: usize = 256;

/// The preview reads the text parts in order and stops once it is full, so a
/// message of many text parts decodes only the ones that reach the preview.
pub(super) fn preview(message: &Message<'_>, text: &[&Value]) -> String {
	let parts: Vec<_> = message.root().parts().collect();
	let mut content = String::new();
	for part in text {
		let Some(piece) = piece_text(&parts, part) else {
			continue;
		};
		let piece = normalize(&piece);
		if piece.is_empty() {
			continue;
		}
		if !content.is_empty() {
			content.push(' ');
		}
		content.push_str(&piece);
		if content.chars().count() >= PREVIEW_CHARS {
			break;
		}
	}
	content.chars().take(PREVIEW_CHARS).collect()
}

/// The decoded text of one text part, HTML as text.
fn piece_text(parts: &[mail_parser::MessagePart<'_>], part: &Value) -> Option<String> {
	let index = part["partId"].as_str()?.parse::<usize>().ok()?;
	let mime_part = parts.get(index)?;
	let text = mime_part.text()?;
	match part["type"].as_str()? {
		"text/html" => Some(mail_parser::decoders::html::html_to_text(&text)),
		"text/plain" => Some(
			String::from_utf8_lossy(&crate::util::mail_parser::unfold_flowed(
				text.as_bytes(),
				mime_part
					.content_type()
					.into_iter()
					.flat_map(|content_type| content_type.attributes()),
			))
			.into_owned(),
		),
		_ => None,
	}
}

/// Whitespace collapsed, invisible characters removed, whitespace collapsed
/// again. Joining normalised pieces with one space gives the same text as
/// normalising their join.
fn normalize(text: &str) -> String {
	text.split_whitespace()
		.collect::<Vec<_>>()
		.join(" ")
		.chars()
		.filter(|&ch| !crate::antispam::scoring_text::read::is_invisible(ch))
		.collect::<String>()
		.split_whitespace()
		.collect::<Vec<_>>()
		.join(" ")
}

/// How many distinct content ids are collected from the HTML bodies, and how
/// long one may be.
const CID_CAP: usize = 4096;
const CID_SPAN: usize = 998;

/// The content ids that the HTML bodies point at with a `cid:` URL.
pub(super) fn referenced_cids(message: &Message<'_>, html: &[&Value]) -> HashSet<String> {
	let parts: Vec<_> = message.root().parts().collect();
	let mut cids = HashSet::new();
	for part in html {
		let Some(text) = part["partId"]
			.as_str()
			.and_then(|id| id.parse::<usize>().ok())
			.and_then(|index| parts.get(index))
			.and_then(|part| part.text())
		else {
			continue;
		};
		// ASCII lowercasing keeps byte offsets, so `lower` indexes `text`.
		let lower = text.to_ascii_lowercase();
		for (start, _) in lower.match_indices("cid:") {
			if cids.len() >= CID_CAP {
				return cids;
			}
			let rest = &text[start + 4..];
			// A content id is a message-id, so one longer than a line is not
			// one; looking no further keeps a body made of `cid:` bounded.
			let window = &rest[..rest.floor_char_boundary(CID_SPAN + 1)];
			let end = window
				.find(|c: char| {
					c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')')
				})
				.unwrap_or(window.len());
			if end > 0 && end <= CID_SPAN {
				cids.insert(rest[..end].to_string());
			}
		}
	}
	cids
}

/// Whether an entry of `attachments` makes `hasAttachment` true: not an
/// `inline` part and not a picture the HTML body embeds through its `cid:`.
pub(super) fn counts_as_attachment(part: &Value, cids: &HashSet<String>) -> bool {
	part["disposition"] != "inline" && !part["cid"].as_str().is_some_and(|cid| cids.contains(cid))
}
