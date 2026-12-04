//! Per address rules: who may write to an account or an alias, and to whom
//! the account may write.
//!
//! One [`AddressRules`] belongs to one account (`accounts.toml`) or one
//! multi-target alias (`address-aliases.toml`) and holds four lists:
//!
//! - `allow_from`: the envelope senders accepted for mail addressed to it.
//! - `deny_from`: the envelope senders refused for mail addressed to it.
//! - `allow_to`: the recipients the account may send to.
//! - `deny_to`: the recipients the account may not send to.
//!
//! An empty allow list allows everybody. A deny entry wins over an allow
//! entry. The lists apply to every sender, local ones included. A sender that
//! is on a non-empty `allow_from` must also have passed SPF or DKIM, or have
//! signed in as a local account; see [`Compiled::needs_verified_sender`].
//!
//! Entries have the shapes of [`crate::antispam::sender_lists`]:
//! `user@example.com`, `example.com` (that domain only) and `*.example.com`
//! (its subdomains). They are stored in their canonical form, so the same
//! entry written in another case or as a Unicode domain is the same entry.

use serde::{Deserialize, Serialize};

use crate::antispam::sender_lists::{Entry, EntryError, MAX_ENTRIES, Matcher};

mod compiled;

pub use compiled::Compiled;
use compiled::Direction;

/// Which of the four lists a change or a read is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleList {
	/// Envelope senders accepted for mail to the account or alias.
	AllowFrom,
	/// Recipients the account may send to.
	AllowTo,
	/// Envelope senders refused for mail to the account or alias.
	DenyFrom,
	/// Recipients the account may not send to.
	DenyTo,
}

impl RuleList {
	/// Every list, in the order they are shown.
	pub const ALL: [RuleList; 4] = [
		RuleList::AllowFrom,
		RuleList::AllowTo,
		RuleList::DenyFrom,
		RuleList::DenyTo,
	];

	/// The name of the list in the state files, the JSON output and the
	/// management API: `allow_from`, `allow_to`, `deny_from` or `deny_to`.
	pub fn key(self) -> &'static str {
		match self {
			RuleList::AllowFrom => "allow_from",
			RuleList::AllowTo => "allow_to",
			RuleList::DenyFrom => "deny_from",
			RuleList::DenyTo => "deny_to",
		}
	}

	/// The name of the list on the command line: `allow-from`, `allow-to`,
	/// `deny-from` or `deny-to`.
	pub fn flag(self) -> &'static str {
		match self {
			RuleList::AllowFrom => "allow-from",
			RuleList::AllowTo => "allow-to",
			RuleList::DenyFrom => "deny-from",
			RuleList::DenyTo => "deny-to",
		}
	}

	/// The list the command-line name `text` stands for.
	pub fn parse(text: &str) -> Option<Self> {
		Self::ALL
			.into_iter()
			.find(|list| list.flag().eq_ignore_ascii_case(text.trim()))
	}
}

/// The rules of one account or one alias. All four lists are empty by
/// default, which allows everything, and an empty list is not written to the
/// state file, so a file nobody set rules in does not change.
///
/// A key that is not one of the four lists is refused when the file is read:
/// a misspelt `allow_form` would otherwise leave the list empty, which allows
/// everybody.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressRules {
	/// Envelope senders accepted. Empty means everybody.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub allow_from: Vec<String>,
	/// Recipients the account may send to. Empty means everybody.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub allow_to: Vec<String>,
	/// Envelope senders refused.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub deny_from: Vec<String>,
	/// Recipients the account may not send to.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub deny_to: Vec<String>,
}

/// The entry `text` in the form the state file keeps: lower case, a Unicode
/// domain as its A-label, a leading `*.` kept.
pub fn canonical(text: &str) -> Result<String, EntryError> {
	Ok(match Entry::parse(text)? {
		Entry::Address(address) => address,
		Entry::Domain(domain) => domain,
		Entry::Subdomains(domain) => format!("*.{domain}"),
	})
}

/// `entries` in their canonical form, each once, in the order they come. An
/// entry that does not parse is kept as it is: its list stays a restriction.
fn canonical_entries(entries: &[String]) -> Vec<String> {
	let mut seen = std::collections::HashSet::with_capacity(entries.len());
	let mut kept = Vec::with_capacity(entries.len());
	for entry in entries {
		let entry = canonical(entry).unwrap_or_else(|_| entry.clone());
		if seen.insert(entry.clone()) {
			kept.push(entry);
		}
	}
	kept
}

impl AddressRules {
	/// Whether no list has an entry.
	pub fn is_empty(&self) -> bool {
		RuleList::ALL.iter().all(|list| self.list(*list).is_empty())
	}

	/// The entries of `list`.
	pub fn list(&self, list: RuleList) -> &[String] {
		match list {
			RuleList::AllowFrom => &self.allow_from,
			RuleList::AllowTo => &self.allow_to,
			RuleList::DenyFrom => &self.deny_from,
			RuleList::DenyTo => &self.deny_to,
		}
	}

	fn list_mut(&mut self, list: RuleList) -> &mut Vec<String> {
		match list {
			RuleList::AllowFrom => &mut self.allow_from,
			RuleList::AllowTo => &mut self.allow_to,
			RuleList::DenyFrom => &mut self.deny_from,
			RuleList::DenyTo => &mut self.deny_to,
		}
	}

	/// Add `entries` to `list`, in their canonical form and without
	/// repeating one the list already has. An entry the list already holds
	/// in another spelling (written by hand) counts as present, and the
	/// list is rewritten with its entries in their canonical form. An entry
	/// that does not parse is kept as it is. Nothing is added when one entry
	/// is not an address or a domain, or when the list would pass
	/// [`MAX_ENTRIES`]. Returns how many entries were new.
	pub fn add(&mut self, list: RuleList, entries: &[String]) -> Result<usize, EntryError> {
		let mut wanted = Vec::with_capacity(entries.len());
		for entry in entries {
			wanted.push(canonical(entry)?);
		}
		let target = self.list_mut(list);
		let mut grown = canonical_entries(target);
		let mut added = 0;
		for entry in wanted {
			if !grown.contains(&entry) {
				grown.push(entry);
				added += 1;
			}
		}
		if grown.len() > MAX_ENTRIES {
			return Err(EntryError(format!(
				"{}: a list holds at most {MAX_ENTRIES} entries",
				list.flag()
			)));
		}
		*target = grown;
		Ok(added)
	}

	/// Take `entries` off `list`, whichever way the list spells them. An
	/// entry the list does not have is ignored. Returns how many entries
	/// were removed.
	pub fn remove(&mut self, list: RuleList, entries: &[String]) -> Result<usize, EntryError> {
		let mut unwanted = Vec::with_capacity(entries.len());
		for entry in entries {
			unwanted.push(canonical(entry)?);
		}
		let target = self.list_mut(list);
		let before = target.len();
		target.retain(|entry| {
			let spelled = canonical(entry).unwrap_or_else(|_| entry.clone());
			!unwanted.contains(&spelled)
		});
		Ok(before - target.len())
	}

	/// Empty `list`. Returns how many entries it held.
	pub fn clear(&mut self, list: RuleList) -> usize {
		std::mem::take(self.list_mut(list)).len()
	}

	/// Empty every list. Returns how many entries there were in all.
	pub fn clear_all(&mut self) -> usize {
		RuleList::ALL.into_iter().map(|list| self.clear(list)).sum()
	}

	/// Whether every entry is an address or a domain and no list holds more
	/// than [`MAX_ENTRIES`]. The error names the list and the entry.
	pub fn validate(&self) -> Result<(), String> {
		for list in RuleList::ALL {
			let entries = self.list(list);
			if entries.len() > MAX_ENTRIES {
				return Err(format!(
					"{}: a list holds at most {MAX_ENTRIES} entries",
					list.key()
				));
			}
			if let Some(error) = entries.iter().find_map(|entry| Entry::parse(entry).err()) {
				return Err(format!("{}: {error}", list.key()));
			}
		}
		Ok(())
	}

	/// The lists in a form the matchers read. An entry that does not parse
	/// is ignored by the matcher, but a list that has entries stays a
	/// restriction: see [`Compiled`].
	pub fn compile(&self) -> Compiled {
		let deny_from = Matcher::new(&self.deny_from);
		let deny_to = Matcher::new(&self.deny_to);
		Compiled::new(
			Direction {
				allow: Matcher::new(&self.allow_from),
				restrict: !self.allow_from.is_empty(),
				deny_unparsed: !self.deny_from.is_empty() && deny_from.is_empty(),
				deny: deny_from,
			},
			Direction {
				allow: Matcher::new(&self.allow_to),
				restrict: !self.allow_to.is_empty(),
				deny_unparsed: !self.deny_to.is_empty() && deny_to.is_empty(),
				deny: deny_to,
			},
		)
	}
}

#[cfg(test)]
mod tests;
