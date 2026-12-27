//! The PatchObject of an `Email/set` update (RFC 8620 section 5.3): a
//! property is either given whole or through `property/member` paths.

use serde_json::Value;

use super::keyword_to_flag;
use crate::imap::mailbox::{self, Flag};

/// What one update does to a property.
enum Change<'a> {
	/// The property was given whole.
	Replace(&'a Value),
	/// Members set or removed one by one, by their unescaped name.
	Members(Vec<(String, &'a Value)>),
}

/// A parsed update. `None` leaves the property as it is.
pub(super) struct EmailPatch<'a> {
	keywords: Option<Change<'a>>,
	mailbox_ids: Option<Change<'a>>,
}

impl<'a> EmailPatch<'a> {
	/// Sort the patch by property. Anything but `keywords`, `mailboxIds`
	/// and one level below them is `invalidPatch`, and so is a property
	/// given together with a path under it.
	pub(super) fn parse(patch: &'a Value) -> Result<Self, &'static str> {
		let mut parsed = EmailPatch {
			keywords: None,
			mailbox_ids: None,
		};
		for (path, value) in patch.as_object().ok_or("invalidPatch")? {
			let (property, member) = match path.split_once('/') {
				Some((property, member)) => (property, Some(member)),
				None => (path.as_str(), None),
			};
			let slot = match property {
				"keywords" => &mut parsed.keywords,
				"mailboxIds" => &mut parsed.mailbox_ids,
				_ => return Err("invalidPatch"),
			};
			let Some(member) = member else {
				if slot.is_some() {
					return Err("invalidPatch");
				}
				*slot = Some(Change::Replace(value));
				continue;
			};
			let member = unescape(member)?;
			match slot.get_or_insert_with(|| Change::Members(Vec::new())) {
				Change::Members(members) => members.push((member, value)),
				Change::Replace(_) => return Err("invalidPatch"),
			}
		}
		Ok(parsed)
	}

	/// Whether the update touches `keywords` at all.
	pub(super) fn sets_keywords(&self) -> bool {
		self.keywords.is_some()
	}

	/// The flags the message has once the update is applied to `current`.
	pub(super) fn flags(&self, current: &[Flag]) -> Result<Vec<Flag>, &'static str> {
		let out = match &self.keywords {
			None => return Ok(current.to_vec()),
			// `null` resets the property to its default, the empty set.
			Some(Change::Replace(Value::Null)) => Vec::new(),
			Some(Change::Replace(value)) => {
				let mut out = Vec::new();
				for (keyword, set) in value.as_object().ok_or("invalidProperties")? {
					if listed(set)? {
						let same = |flag: &Flag| {
							crate::api::jmap::objects::jmap_keyword(flag)
								.is_some_and(|name| name.eq_ignore_ascii_case(keyword))
						};
						if !out.iter().any(same) {
							out.push(keyword_to_flag(keyword)?);
						}
					}
				}
				out
			}
			Some(Change::Members(members)) => {
				let mut out = current.to_vec();
				for (keyword, value) in members {
					let same = |flag: &Flag| {
						crate::api::jmap::objects::jmap_keyword(flag)
							.is_some_and(|name| name.eq_ignore_ascii_case(keyword))
					};
					if set_or_remove(value)? {
						if !out.iter().any(same) {
							out.push(keyword_to_flag(keyword)?);
						}
					} else {
						out.retain(|flag| !same(flag));
					}
				}
				out
			}
		};
		// Same per-message cap IMAP STORE / APPEND enforce; refusing here
		// keeps the three paths consistent.
		if mailbox::count_keywords(&out).is_none() {
			return Err("invalidProperties");
		}
		Ok(out)
	}

	/// The mailbox the update leaves the message in, `None` when the update
	/// does not say. A stored message lives in exactly one mailbox, and a
	/// message is always in at least one (RFC 8621 section 4), so a whole
	/// `mailboxIds` without a `true` member is `invalidProperties`.
	pub(super) fn target_mailbox(&self, source: &str) -> Result<Option<String>, &'static str> {
		match &self.mailbox_ids {
			None => Ok(None),
			Some(Change::Replace(value)) => {
				let members = value.as_object().ok_or("invalidProperties")?;
				let mut ids = Vec::new();
				for (name, value) in members {
					if listed(value)? {
						ids.push(name.clone());
					}
				}
				match ids.len() {
					0 => Err("invalidProperties"),
					1 => Ok(ids.pop()),
					_ => Err("tooManyMailboxes"),
				}
			}
			Some(Change::Members(members)) => {
				let mut ids = vec![source.to_string()];
				for (name, value) in members {
					let held = ids.iter().any(|id| id.eq_ignore_ascii_case(name));
					if !set_or_remove(value)? {
						ids.retain(|id| !id.eq_ignore_ascii_case(name));
					} else if !held {
						ids.push(name.clone());
					}
				}
				match ids.len() {
					0 => Err("invalidProperties"),
					1 => Ok(ids.pop()),
					_ => Err("tooManyMailboxes"),
				}
			}
		}
	}
}

/// The value of a member path: `true` adds the member, `null` removes it.
fn set_or_remove(value: &Value) -> Result<bool, &'static str> {
	match value {
		Value::Bool(true) => Ok(true),
		Value::Null => Ok(false),
		_ => Err("invalidProperties"),
	}
}

/// The value of a member of a whole object: `true` adds it, and a `false`
/// member is not part of the set, so it is skipped rather than refused.
fn listed(value: &Value) -> Result<bool, &'static str> {
	match value {
		Value::Bool(set) => Ok(*set),
		_ => Err("invalidProperties"),
	}
}

/// Decode one JSON Pointer token (RFC 6901). A bare `/` would point below a
/// boolean, which has nothing under it. A `~` must be followed by `0` or
/// `1`; any other escape is `invalidPatch`.
fn unescape(token: &str) -> Result<String, &'static str> {
	if token.contains('/') {
		return Err("invalidPatch");
	}
	let mut out = String::with_capacity(token.len());
	let mut chars = token.chars();
	while let Some(c) = chars.next() {
		if c != '~' {
			out.push(c);
			continue;
		}
		match chars.next() {
			Some('0') => out.push('~'),
			Some('1') => out.push('/'),
			_ => return Err("invalidPatch"),
		}
	}
	Ok(out)
}
