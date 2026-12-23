//! Reads the text a browser may show from HTML, leaving out tags, attributes,
//! comments and style rules. Text between markup is kept, with entities
//! decoded. A doubt is read as text, because the sender chooses the markup:
//! whatever a client might show is kept, and only what every reader hides is
//! dropped. Each byte is looked at a bounded number of times whatever the
//! input: a search for an end tag moves past what it read, and a search that
//! finds none is not repeated.

/// Elements whose content is read as it is stored, up to their own end tag
/// (see `element_end`): inside them a browser reads quotes and tags by other
/// rules. `plaintext` is not here: it has no end tag, so the rest of the part
/// is text (see `element`).
const OTHER_RULES: &[&[u8]] = &[
	b"svg",
	b"math",
	b"xmp",
	b"iframe",
	b"noembed",
	b"noframes",
	b"noscript",
	b"select",
	b"template",
];

/// Inline elements: they join the words around them instead of separating them.
const INLINE: &[&[u8]] = &[
	b"a", b"abbr", b"b", b"big", b"code", b"del", b"em", b"font", b"i", b"ins", b"kbd", b"label",
	b"mark", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"tt", b"u", b"var",
	b"wbr", b"bdi", b"bdo", b"cite", b"data", b"dfn", b"nobr", b"q", b"samp", b"time",
];

/// Return visible HTML text, without tag names, attributes or style rules.
pub(super) fn visible(bytes: &[u8]) -> Vec<u8> {
	let mut reader = Reader {
		bytes,
		out: Vec::with_capacity(bytes.len()),
		no_style_end: false,
		no_script_end: false,
		no_title_end: false,
		no_textarea_end: false,
	};
	let mut i = 0;
	while i < bytes.len() {
		match reader.step(i) {
			Some(next) => i = next,
			None => break,
		}
	}
	decode_entities(&reader.out)
}

/// The visible text read so far, and whether an end tag was searched for and
/// not found, per raw text element.
struct Reader<'a> {
	bytes: &'a [u8],
	out: Vec<u8>,
	no_style_end: bool,
	no_script_end: bool,
	no_title_end: bool,
	no_textarea_end: bool,
}

impl Reader<'_> {
	/// Read what starts at `i`. Returns the index to read from next, or `None`
	/// when the rest of the part was copied as it is.
	fn step(&mut self, i: usize) -> Option<usize> {
		if self.bytes[i] != b'<' {
			let end = self.bytes[i..]
				.iter()
				.position(|&b| b == b'<')
				.map_or(self.bytes.len(), |n| i + n);
			copy_text(&mut self.out, &self.bytes[i..end]);
			return Some(end);
		}
		self.markup(i)
	}

	/// Read the markup that starts at the `<` at `i`.
	fn markup(&mut self, i: usize) -> Option<usize> {
		let bytes = self.bytes;
		if bytes.get(i..i + 4) == Some(b"<!--") {
			// Some clients show a conditional comment: it is not a comment.
			if bytes
				.get(i..i + 7)
				.is_some_and(|start| start.eq_ignore_ascii_case(b"<!--[if"))
			{
				return self.skip_to_gt(i);
			}
			return match comment_end(bytes, i) {
				Some(end) => Some(end),
				None => {
					copy_text(&mut self.out, &bytes[i..]);
					None
				}
			};
		}
		if matches!(bytes.get(i + 1), Some(b'!' | b'?'))
			|| (bytes.get(i + 1) == Some(&b'/')
				&& !bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic))
		{
			return self.skip_to_gt(i);
		}
		if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic)
			|| (bytes.get(i + 1) == Some(&b'/')
				&& bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic))
		{
			return self.element(i);
		}
		self.out.push(b' ');
		Some(i + 1)
	}

	/// Skip to the first `>` after the `<` at `i`, whatever sits between, and
	/// write one space for it. Without a `>` the rest is copied and read no
	/// further.
	fn skip_to_gt(&mut self, i: usize) -> Option<usize> {
		let bytes = self.bytes;
		self.out.push(b' ');
		match bytes[i..].iter().position(|&b| b == b'>') {
			Some(n) => Some(i + n + 1),
			None => {
				copy_text(&mut self.out, &bytes[i..]);
				None
			}
		}
	}

	/// Read the element tag at the `<` at `i`, and what its content holds.
	fn element(&mut self, i: usize) -> Option<usize> {
		let bytes = self.bytes;
		let closing = bytes.get(i + 1) == Some(&b'/');
		let name_start = if closing { i + 2 } else { i + 1 };
		let name_end = tag_name_end(bytes, name_start);
		let name = &bytes[name_start..name_end];
		let Some((end, _)) = tag_end(bytes, name_end) else {
			copy_text(&mut self.out, &bytes[i..]);
			return None;
		};
		if !is_one_of(name, INLINE) {
			self.out.push(b' ');
		}
		if closing {
			return Some(end);
		}
		if name.eq_ignore_ascii_case(b"plaintext") {
			// No end tag: the rest of the part is text.
			copy_text(&mut self.out, &bytes[end..]);
			return None;
		}
		if is_one_of(name, OTHER_RULES) {
			return self.stored_content(name, end);
		}
		self.raw_content(name, end)
	}

	/// The content of an element read as stored, from its tag at `end` up to
	/// its end tag. The content is kept as text, as a doubt is, and markup
	/// after the end tag is read as markup again. Without an end tag the rest
	/// is copied and read no further.
	fn stored_content(&mut self, name: &[u8], end: usize) -> Option<usize> {
		let bytes = self.bytes;
		match element_end(bytes, end, name) {
			Some((content_end, after)) => {
				copy_text(&mut self.out, &bytes[end..content_end]);
				if !is_one_of(name, INLINE) {
					self.out.push(b' ');
				}
				Some(after)
			}
			None => {
				copy_text(&mut self.out, &bytes[end..]);
				None
			}
		}
	}

	/// The content of a raw text element that starts after its tag at `end`:
	/// dropped up to its end tag, except that title and textarea keep it.
	fn raw_content(&mut self, name: &[u8], end: usize) -> Option<usize> {
		let bytes = self.bytes;
		let keeps = is_one_of(name, &[b"title", b"textarea"]);
		let (close, no_end): (&[u8], &mut bool) = if name.eq_ignore_ascii_case(b"style") {
			(b"</style", &mut self.no_style_end)
		} else if name.eq_ignore_ascii_case(b"script") {
			(b"</script", &mut self.no_script_end)
		} else if name.eq_ignore_ascii_case(b"title") {
			(b"</title", &mut self.no_title_end)
		} else if name.eq_ignore_ascii_case(b"textarea") {
			(b"</textarea", &mut self.no_textarea_end)
		} else {
			return Some(end);
		};
		if !*no_end {
			if let Some(pos) = raw_text_end(bytes, end, close) {
				if keeps {
					copy_text(&mut self.out, &bytes[end..pos]);
				}
				return Some(pos);
			}
			*no_end = true;
		}
		if keeps {
			// Without its end tag, what follows is the text of the element.
			copy_text(&mut self.out, &bytes[end..]);
			return None;
		}
		Some(end)
	}
}

/// Whether decoded HTML bytes and declared charsets are safe to interpret as UTF-8 markup.
pub(super) fn readable(bytes: &[u8], charsets: &[String]) -> bool {
	!bytes.contains(&0)
		&& !bytes.contains(&0x1b)
		&& !charsets.iter().any(|charset| {
			[
				"utf-16", "utf16", "utf-7", "utf7", "ucs-2", "ucs2", "unicode", "iso-2022", "hz",
			]
			.iter()
			.any(|p| {
				charset
					.get(..p.len())
					.is_some_and(|s| s.eq_ignore_ascii_case(p))
			})
		})
}

fn copy_text(out: &mut Vec<u8>, text: &[u8]) {
	out.extend(text.iter().map(|&b| if b == b'<' { b' ' } else { b }));
}

/// The index after the `>` that ends the tag whose attributes start at `i`,
/// and whether the `/` just before that `>` closes the tag (it is not part of
/// an unquoted attribute value). Quotes count only inside a value; `=` starts
/// an attribute name when no name precedes it, as the HTML standard says.
fn tag_end(bytes: &[u8], mut i: usize) -> Option<(usize, bool)> {
	#[derive(Clone, Copy)]
	enum State {
		BeforeName,
		Name,
		AfterName,
		BeforeValue,
		Quoted(u8),
		Unquoted,
	}
	let mut state = State::BeforeName;
	let mut closes_itself = false;
	while i < bytes.len() {
		let b = bytes[i];
		if b == b'>' && !matches!(state, State::Quoted(_)) {
			return Some((i + 1, closes_itself));
		}
		state = match state {
			State::BeforeName => {
				if b.is_ascii_whitespace() || b == b'/' {
					State::BeforeName
				} else {
					State::Name
				}
			}
			State::Name => {
				if b.is_ascii_whitespace() {
					State::AfterName
				} else if b == b'/' {
					State::BeforeName
				} else if b == b'=' {
					State::BeforeValue
				} else {
					State::Name
				}
			}
			State::AfterName => {
				if b.is_ascii_whitespace() {
					State::AfterName
				} else if b == b'/' {
					State::BeforeName
				} else if b == b'=' {
					State::BeforeValue
				} else {
					State::Name
				}
			}
			State::BeforeValue => {
				if b.is_ascii_whitespace() {
					State::BeforeValue
				} else if matches!(b, b'"' | b'\'') {
					State::Quoted(b)
				} else {
					State::Unquoted
				}
			}
			State::Quoted(q) => {
				if b == q {
					State::BeforeName
				} else {
					State::Quoted(q)
				}
			}
			State::Unquoted => {
				if b.is_ascii_whitespace() {
					State::BeforeName
				} else {
					State::Unquoted
				}
			}
		};
		closes_itself = b == b'/' && !matches!(state, State::Unquoted | State::Quoted(_));
		i += 1;
	}
	None
}

fn comment_end(bytes: &[u8], start: usize) -> Option<usize> {
	if bytes.get(start..start + 4) != Some(b"<!--") {
		return None;
	}
	if bytes.get(start..start + 5) == Some(b"<!-->") {
		return Some(start + 5);
	}
	if bytes.get(start..start + 6) == Some(b"<!--->") {
		return Some(start + 6);
	}
	let mut i = start + 4;
	while i + 2 < bytes.len() {
		if bytes.get(i..i + 3) == Some(b"-->") {
			return Some(i + 3);
		}
		if bytes.get(i..i + 4) == Some(b"--!>") {
			return Some(i + 4);
		}
		i += 1;
	}
	None
}

fn raw_text_end(bytes: &[u8], from: usize, close: &[u8]) -> Option<usize> {
	let mut i = from;
	while i + close.len() < bytes.len() {
		if bytes[i] == b'<'
			&& bytes[i..i + close.len()].eq_ignore_ascii_case(close)
			&& bytes
				.get(i + close.len())
				.is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))
		{
			return Some(i);
		}
		i += 1;
	}
	None
}

/// The end tag of the element `name` whose content starts at `from`: the index
/// where that tag starts and the index after it. Nested elements of the same
/// name are counted. Inside `svg` or `math` a same-name tag ending in `/>`
/// opens nothing; anywhere else its `/>` is ignored and it counts as opening.
/// A `script`, `style`, `title` or `textarea` opened inside is skipped to its
/// own end tag, as raw text, unless it is a self-closing tag inside `svg` or
/// `math`. A `<` inside an attribute value or a comment is not read as markup.
/// `None` when no end tag closes the element, or a raw text element inside it
/// has no end tag.
fn element_end(bytes: &[u8], from: usize, name: &[u8]) -> Option<(usize, usize)> {
	let foreign = is_one_of(name, &[b"svg", b"math"]);
	let mut depth = 0usize;
	let mut i = from;
	loop {
		let at = i + bytes[i..].iter().position(|&b| b == b'<')?;
		if bytes.get(at..at + 4) == Some(b"<!--") {
			i = comment_end(bytes, at)?;
			continue;
		}
		let closing = bytes.get(at + 1) == Some(&b'/');
		let name_at = if closing { at + 2 } else { at + 1 };
		if !bytes.get(name_at).is_some_and(u8::is_ascii_alphabetic) {
			i = at + 1;
			continue;
		}
		let name_end = tag_name_end(bytes, name_at);
		let inner = &bytes[name_at..name_end];
		let same = inner.eq_ignore_ascii_case(name);
		let (tag, self_closing) = tag_end(bytes, name_end)?;
		let opens_nothing = foreign && self_closing;
		if same && closing {
			if depth == 0 {
				return Some((at, tag));
			}
			depth -= 1;
		} else if same {
			if !opens_nothing {
				depth += 1;
			}
		} else if !closing
			&& !opens_nothing
			&& let Some(close) = raw_close_after(inner, name)
		{
			i = raw_text_end(bytes, tag, close)?;
			continue;
		}
		i = tag;
	}
}

/// The index where the tag name that starts at `name_at` ends: the first
/// whitespace, `/` or `>`, or the end of the bytes.
fn tag_name_end(bytes: &[u8], name_at: usize) -> usize {
	(name_at..bytes.len())
		.find(|&at| bytes[at].is_ascii_whitespace() || matches!(bytes[at], b'/' | b'>'))
		.unwrap_or(bytes.len())
}

/// The end tag that closes a raw text element whose tag name is `inner`, when
/// that name is `script`, `style`, `title` or `textarea` and is not `name`.
fn raw_close_after(inner: &[u8], name: &[u8]) -> Option<&'static [u8]> {
	const RAW: [(&[u8], &[u8]); 4] = [
		(b"script", b"</script"),
		(b"style", b"</style"),
		(b"title", b"</title"),
		(b"textarea", b"</textarea"),
	];
	RAW.iter().find_map(|&(tag, close)| {
		(inner.eq_ignore_ascii_case(tag) && !name.eq_ignore_ascii_case(tag)).then_some(close)
	})
}

fn is_one_of(name: &[u8], names: &[&[u8]]) -> bool {
	names.iter().any(|n| name.eq_ignore_ascii_case(n))
}

fn decode_entities(input: &[u8]) -> Vec<u8> {
	let mut out = Vec::with_capacity(input.len());
	for chunk in input.utf8_chunks() {
		let valid = chunk.valid();
		if valid.contains('&') {
			let decoded = mail_parser::decoders::html::html_to_text(valid);
			if valid
				.as_bytes()
				.first()
				.is_some_and(u8::is_ascii_whitespace)
			{
				out.push(b' ');
			}
			out.extend_from_slice(decoded.as_bytes());
			if valid.as_bytes().last().is_some_and(u8::is_ascii_whitespace) {
				out.push(b' ');
			}
		} else {
			out.extend_from_slice(valid.as_bytes());
		}
		out.extend_from_slice(chunk.invalid());
	}
	out
}
