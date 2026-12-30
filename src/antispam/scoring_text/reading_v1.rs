//! The reading of version 1: how a message was read and tokenised before the
//! tokeniser of version 2 (`bayes::segment`).
//!
//! The learning ledger keeps the version of the tokeniser each lesson was
//! counted with. A lesson of version 1 is taken back with this module, and a
//! message is looked up under the digest of this reading as well, so a message
//! learned before the upgrade is recognised and not learned twice. This module
//! only serves lessons of version 1 and does not change: a change here moves
//! the tokens of lessons already counted. It is a copy of the reading as it
//! was, its byte budgets and its tokeniser included. What it still shares with
//! the current reading is not tokenisation and is not frozen here: the walk of
//! the message, the reader of HTML, the unfolding of flowed text and the seams
//! of the cut.

use std::collections::{BinaryHeap, HashSet};

use super::read;
use super::{Reading, ScoringText, Window, header_block, html};
use crate::antispam::attachments::walk::{self, Limits};
use crate::antispam::bayes::TokenTag;
use crate::antispam::training_queue::{seam_after, seam_before};
use crate::util::mail_parser::unfold_flowed;

const MIN_TOKEN_LEN: usize = 2;
const MAX_TOKEN_LEN: usize = 30;
const MAX_TOKEN: usize = 30;
const MAX_TRAINING_BYTES: usize = 256 * 1024;
const MAX_DECODED: usize = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_PARTS: usize = 10_000;

/// The reading of `raw` as version 1 had it. A panic is an unread message.
pub(crate) fn scoring_text(raw: &[u8]) -> ScoringText {
	std::panic::catch_unwind(|| reduce(raw)).unwrap_or_else(|_| ScoringText {
		text: String::new(),
		clipped: true,
		unread: true,
	})
}

fn reduce(raw: &[u8]) -> ScoringText {
	let mut window = Window::default();
	match extract(raw, &mut window) {
		Some(()) => window.finish(),
		None => {
			let mut window = Window::<V1>::default();
			window.push_bytes(raw);
			let mut reduced = window.finish();
			reduced.clipped = true;
			reduced
		}
	}
}

struct TextPart {
	bytes: Vec<u8>,
	charsets: Vec<String>,
	params: Vec<(String, String)>,
	html: bool,
}

fn extract(raw: &[u8], window: &mut Window<V1>) -> Option<()> {
	read::push_header(window, header_block(raw));
	let limits = Limits {
		max_depth: MAX_DEPTH,
		max_parts: MAX_PARTS,
		max_decoded: MAX_DECODED,
		deadline: None,
	};
	let mut complete = true;
	let mut ambiguous = false;
	let mut parts: Vec<TextPart> = Vec::new();
	let walked = walk::walk_text(raw, &limits, |leaf| {
		ambiguous |= leaf.ambiguous;
		let text = leaf.declared_type.starts_with("text/")
			|| leaf
				.declared_types
				.iter()
				.any(|declared| declared.starts_with("text/"));
		if text {
			complete &= !leaf.truncated;
			let charsets = leaf.charsets.clone();
			let params = leaf.content_type_params.clone();
			let html = leaf.declared_type == "text/html"
				&& !leaf.declared_types.is_empty()
				&& leaf
					.declared_types
					.iter()
					.all(|declared| declared == "text/html");
			parts.push(TextPart {
				bytes: leaf.content,
				charsets: charsets.clone(),
				params: params.clone(),
				html,
			});
			for content in leaf.alternates {
				parts.push(TextPart {
					bytes: content,
					charsets: charsets.clone(),
					params: params.clone(),
					html,
				});
			}
		} else if leaf.truncated
			&& leaf
				.declared_types
				.iter()
				.any(|kind| kind.starts_with("message/") || kind.starts_with("multipart/"))
		{
			complete = false;
		}
	});
	if walked.stopped.is_some() || !complete {
		return None;
	}
	for part in &parts {
		if part.html && html::readable(&part.bytes, &part.charsets) {
			read::push_part(window, &html::visible(&part.bytes), &part.charsets);
			for host in crate::antispam::urls::text_hosts(&part.bytes, 50) {
				window.push_str(&host);
			}
			continue;
		}
		let bytes = unfold_flowed(
			&part.bytes,
			part.params
				.iter()
				.map(|(name, value)| (name.as_str(), value.as_str())),
		);
		read::push_part(window, &part.bytes, &part.charsets);
		if bytes[..] != part.bytes[..] {
			read::push_part(window, &bytes, &part.charsets);
		}
	}
	if ambiguous || walked.ambiguous {
		window.push_bytes(raw);
	}
	Some(())
}

/// The window of `text` a message is trained on or scored on, as version 1
/// cut it.
fn training_window(text: &str) -> std::borrow::Cow<'_, str> {
	if text.len() <= MAX_TRAINING_BYTES {
		return std::borrow::Cow::Borrowed(text);
	}
	let bytes = text.as_bytes();
	let mut head = seam_before(bytes, MAX_TRAINING_BYTES / 2);
	while !text.is_char_boundary(head) {
		head -= 1;
	}
	let mut tail = seam_after(
		bytes,
		bytes.len() - (MAX_TRAINING_BYTES - MAX_TRAINING_BYTES / 2 - 1),
	);
	while !text.is_char_boundary(tail) {
		tail += 1;
	}
	let mut window = String::with_capacity(MAX_TRAINING_BYTES);
	window.push_str(&text[..head]);
	window.push('\n');
	window.push_str(&text[tail..]);
	std::borrow::Cow::Owned(window)
}

/// Frozen: its output is fixed by the golden test, because accounts were
/// trained with it. It does not follow the current reading.
#[derive(Default)]
struct V1;

impl Reading for V1 {
	fn push_chars(
		window: &mut Window<Self>,
		chars: impl Iterator<Item = char>,
		accented_only: bool,
	) {
		let mut token = String::new();
		let mut too_long = false;
		let mut accented = false;
		for c in chars.chain(std::iter::once(' ')) {
			if read::is_invisible(c) {
				accented = true;
				continue;
			}
			if c.is_alphanumeric() {
				if token.len() + c.len_utf8() > MAX_TOKEN {
					too_long = true;
				} else if !too_long {
					token.push(c);
				}
				accented |= !c.is_ascii();
				continue;
			}
			if !too_long && token.len() >= 2 && (accented || !accented_only) {
				window.push_token(&token);
			}
			token.clear();
			too_long = false;
			accented = false;
		}
	}
}

/// The tokens of `text` as version 1 split it: maximal runs of alphanumeric
/// characters, lowercased, of 2 to 30 bytes, each once, in order.
#[cfg(test)]
pub(crate) fn tokenize_v1(text: &str) -> Vec<String> {
	tokenize_bounded_v1(text, usize::MAX)
}

fn tokenize_bounded_v1(text: &str, max_tokens: usize) -> Vec<String> {
	let mut seen = HashSet::new();
	let mut tokens = Vec::new();
	for raw in text.split(|c: char| !c.is_alphanumeric()) {
		if tokens.len() >= max_tokens {
			break;
		}
		if (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&raw.len()) {
			let token = raw.to_lowercase();
			if seen.insert(token.clone()) {
				tokens.push(token);
			}
		}
	}
	tokens
}

fn sample_tokens_without_v1(
	text: &str,
	cap: usize,
	tag_of: impl Fn(&str) -> TokenTag,
) -> Vec<String> {
	if cap == 0 {
		return Vec::new();
	}
	let mut kept: BinaryHeap<(TokenTag, String)> = BinaryHeap::with_capacity(cap + 1);
	let mut tags: HashSet<TokenTag> = HashSet::with_capacity(cap + 1);
	for raw in text.split(|c: char| !c.is_alphanumeric()) {
		if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&raw.len()) {
			continue;
		}
		let token = raw.to_lowercase();
		let tag = tag_of(&token);
		if tags.contains(&tag) {
			continue;
		}
		if kept.len() < cap {
			tags.insert(tag);
			kept.push((tag, token));
		} else if kept.peek().is_some_and(|(worst, _)| tag < *worst) {
			if let Some((evicted, _)) = kept.pop() {
				tags.remove(&evicted);
			}
			tags.insert(tag);
			kept.push((tag, token));
		}
	}
	kept.into_sorted_vec()
		.into_iter()
		.map(|(_, token)| token)
		.collect()
}

/// The distinct tokens a lesson of version 1 counts for `text`, at most `cap`:
/// all of them in order of appearance when they fit, else a keyed sample by
/// the smallest tags, as the version 1 window did.
pub(crate) fn lesson_tokens_v1(
	text: &str,
	cap: usize,
	tag_of: impl Fn(&str) -> TokenTag,
) -> Vec<String> {
	let window = training_window(text);
	let first = tokenize_bounded_v1(&window, cap + 1);
	if first.len() <= cap {
		return first;
	}
	sample_tokens_without_v1(&window, cap, tag_of)
}
