//! What of a header decides a message's thread, as digests, and the line
//! that holds them in the lookup file.
//!
//! With encryption on, a line is sealed for the account like its mail and
//! written in base64, so a stolen disk does not learn the subjects and the
//! message ids of the account. The grouping of messages into threads is not
//! sealed: it is kept in the record file, readable without the key, so that
//! the thread ids survive a change of key. A line can always be worked out
//! again from the message, so a line that cannot be opened is dropped and
//! rebuilt.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use uuid::Uuid;

use crate::imap::session::base_subject::base_subject_and_reply;
use crate::imap::session::thread_references::msgid::{self, Key};
use crate::storage::MessageCrypto;

/// Most references of one message that are saved: the first, the root of the
/// conversation, and the ones nearest the message.
const MAX_SAVED_REFERENCES: usize = 16;

#[derive(Debug, Clone)]
pub(super) struct Keys {
	pub(super) subject: Key,
	pub(super) own: Option<Key>,
	/// In header order, the parent last.
	pub(super) references: Vec<Key>,
}

impl Keys {
	pub(super) fn of(raw: &[u8]) -> Self {
		let (header, _) = crate::util::header_block::split_at_blank_line(raw);
		let text = String::from_utf8_lossy(header);
		let field = |name| crate::util::header::header_value(&text, name);
		let (base, _) = base_subject_and_reply(&field("subject").unwrap_or_default());
		Self {
			subject: msgid::digest(base.as_bytes()),
			own: field("message-id").as_deref().and_then(msgid::first_id),
			references: msgid::references(
				field("references").as_deref(),
				field("in-reply-to").as_deref(),
			),
		}
	}

	/// These keys as they are saved.
	pub(super) fn trimmed(mut self) -> Self {
		let all = self.references.len();
		if all > MAX_SAVED_REFERENCES {
			self.references.drain(1..=all - MAX_SAVED_REFERENCES);
		}
		self
	}
}

/// The line of `id`, newline included. `None` stands for a message that is
/// gone, whose keys can no longer be worked out.
pub(super) fn line(
	id: Uuid,
	keys: Option<&Keys>,
	account: &str,
	crypto: &MessageCrypto,
) -> std::io::Result<String> {
	let text = match keys {
		None => format!("{id} - - -"),
		Some(keys) => {
			let references = match keys.references.as_slice() {
				[] => "-".to_string(),
				all => all.iter().map(hex).collect::<Vec<_>>().join(","),
			};
			let own = keys.own.as_ref().map_or_else(|| "-".to_string(), hex);
			format!("{id} {} {own} {references}", hex(&keys.subject))
		}
	};
	Ok(match crypto.write_owner_for_account(account) {
		None => format!("{text}\n"),
		Some(owner) => format!(
			"{}\n",
			STANDARD.encode(crypto.seal_for(&owner, text.as_bytes())?)
		),
	})
}

/// A line read back.
pub(super) struct Parsed {
	pub(super) id: Uuid,
	pub(super) keys: Option<Keys>,
	/// Whether it is sealed, or not, as a line written now would be.
	pub(super) current: bool,
}

/// `None` for a line that cannot be opened or is not one.
pub(super) fn parse(line: &str, account: &str, crypto: &MessageCrypto) -> Option<Parsed> {
	let target = crypto.write_owner_for_account(account);
	let (text, current) = if line.contains(' ') {
		(line.to_string(), target.is_none())
	} else {
		let (plain, owner) = crypto.open_owned(&STANDARD.decode(line).ok()?).ok()?;
		(String::from_utf8(plain).ok()?, target == Some(owner))
	};
	let mut fields = text.split(' ');
	let id = Uuid::parse_str(fields.next()?).ok()?;
	let (subject, own, references) = (fields.next()?, fields.next()?, fields.next()?);
	let optional = |text: &str| match text {
		"-" => Some(None),
		text => unhex(text).map(Some),
	};
	let keys = match optional(subject)? {
		None => None,
		Some(subject) => Some(Keys {
			subject,
			own: optional(own)?,
			references: match references {
				"-" => Vec::new(),
				text => text.split(',').map(unhex).collect::<Option<_>>()?,
			},
		}),
	};
	Some(Parsed { id, keys, current })
}

fn hex(key: &Key) -> String {
	key.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Key> {
	if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
		return None;
	}
	let mut key = Key::default();
	for (index, byte) in key.iter_mut().enumerate() {
		*byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
	}
	Some(key)
}
