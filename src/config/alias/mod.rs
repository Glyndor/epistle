//! Multi-target alias definitions: one address fanning out to several accounts.

use serde::{Deserialize, Serialize};

/// An alias address delivering to multiple local accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alias {
	/// The alias address (e.g. `team@example.org`).
	pub address: String,
	/// Member addresses the alias delivers to (each a local account address).
	pub members: Vec<String>,
	/// Addresses permitted to send *as* this alias (From / MAIL FROM). Empty
	/// means any member may; a non-member is always refused.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub senders: Vec<String>,
	/// Keep the membership private: when true (the default) the member list is
	/// not disclosed through directory queries. Set false to make it visible.
	#[serde(default = "default_hidden")]
	pub hidden: bool,
	/// Treat this alias as a mailing list: when set, delivered copies carry
	/// `List-Id` (this value), `List-Post`, and `List-Unsubscribe` headers
	/// (RFC 2369/2919). Absent means a plain alias with no list headers.
	/// The value is written between the angle brackets the server adds, so it
	/// has to be an identifier those brackets can carry: a dot-atom of
	/// non-empty `atext` atoms joined by single dots. Anything else is
	/// refused at load.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub list_id: Option<String>,
	/// Who may write to the alias (`allow_from`, `deny_from`), checked besides
	/// the rules of each member account. Empty lists, which allow everybody,
	/// are not written. Set with `epistle alias rules`.
	#[serde(
		default,
		skip_serializing_if = "crate::address_rules::AddressRules::is_empty"
	)]
	pub rules: crate::address_rules::AddressRules,
}

/// Aliases hide their membership by default (privacy / secure by default).
fn default_hidden() -> bool {
	true
}

impl Alias {
	/// Whether the rules of the alias are the ones an alias may have: it only
	/// receives mail, so it has the two lists about senders, and every entry
	/// is an address or a domain. Kept apart from [`Self::validate`]: the
	/// configuration file's tables are refused with these errors, but the
	/// state file, which a command writes, is read with a note instead, so a
	/// rule that does not load never stops the server or the command that
	/// clears it.
	pub fn validate_rules(&self) -> Result<(), String> {
		if !self.rules.allow_to.is_empty() || !self.rules.deny_to.is_empty() {
			return Err(format!(
				"alias {} has allow_to or deny_to rules, which only an account has",
				self.address
			));
		}
		self.rules
			.validate()
			.map_err(|why| format!("alias {}: rules {why}", self.address))
	}

	/// An alias must deliver somewhere.
	pub fn validate(&self) -> Result<(), String> {
		if self.members.is_empty() {
			return Err(format!("alias {} has no members", self.address));
		}
		// The table is loaded without running its addresses through the
		// address parser, so the Unicode line and paragraph separators the
		// parser refuses are refused here too.
		let separated = std::iter::once(&self.address)
			.chain(&self.members)
			.chain(&self.senders)
			.find(|address| crate::util::validation::has_line_separator(address));
		if let Some(address) = separated {
			return Err(format!(
				"alias {}: {address:?} carries a Unicode line or paragraph separator",
				self.address
			));
		}
		// Every address of the alias must be one epistle can act on: a
		// well-formed local part and a domain with at least one dot. The
		// command line refuses the same shapes when it writes the table, so
		// a config file cannot hold an alias `epistle alias add` would not
		// write.
		for (label, address) in std::iter::once(("address", &self.address))
			.chain(self.members.iter().map(|member| ("member", member)))
			.chain(self.senders.iter().map(|sender| ("sender", sender)))
		{
			if let Err(why) = crate::util::address_reason::parse(address) {
				return Err(format!(
					"alias {}: {label} {address:?}: {why}",
					self.address
				));
			}
		}
		if let Some(list_id) = &self.list_id
			&& !usable_list_id(list_id)
		{
			return Err(format!(
				"alias {} has a list_id the list headers cannot carry",
				self.address
			));
		}
		Ok(())
	}
}

/// Whether `list_id` is an identifier the `List-Id` field can carry between
/// the angle brackets the server writes: RFC 2919 puts an identifier there, so
/// the value is read as a dot-atom, `atext` atoms joined by single dots.
///
/// A `>` would close those brackets early and leave the rest of the value
/// outside the identifier, a `<` would open a second pair inside them, a space
/// would split the identifier into two words, and a control character would end
/// the line and let the rest of the value read as further headers. A phrase
/// such as `Team List team.example.org` is none of those, but it is not an
/// identifier either: RFC 2919 spells a phrase as `Team List <id>`, with the
/// description outside the brackets, and this server does not compose one.
///
/// The bytes checked are the bytes written: the value goes between the brackets
/// as it stands, so whitespace around it is refused rather than trimmed for the
/// check and written as it came. Neither such a case reaches a message: the
/// configuration refuses the alias at load, and the writer that composes the
/// block asks this again, so a directory built in process is held to the same
/// rule.
pub(crate) fn usable_list_id(list_id: &str) -> bool {
	let identifier = list_id.trim();
	!identifier.is_empty()
		&& list_id
			.split('.')
			.all(|atom| !atom.is_empty() && atom.chars().all(is_atext))
}

/// One character of an `atext` atom (RFC 5322 section 3.2.3): a letter, a
/// digit or one of the specials an address local part may carry.
fn is_atext(character: char) -> bool {
	character.is_ascii_alphanumeric() || crate::util::validation::ATEXT.contains(character)
}

#[cfg(test)]
mod tests;
