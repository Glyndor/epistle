//! The four lists of one [`super::AddressRules`] compiled for lookups.

use crate::antispam::sender_lists::Matcher;

/// The lists of one account or alias, ready to answer for one address.
///
/// A list that has entries in the state file restricts even when none of
/// them parses (a hand-edited file): the entries that do not parse match
/// nothing, so a restriction made of them refuses everybody instead of
/// quietly allowing everybody. The same holds for `deny_from` and `deny_to`:
/// a deny list whose entries all fail to parse refuses everybody instead of
/// quietly refusing nobody.
#[derive(Clone, Debug, Default)]
pub struct Compiled {
	allow_from: Matcher,
	restrict_from: bool,
	deny_from: Matcher,
	/// `deny_from` has entries: it restricts even when none of them parses.
	restrict_deny_from: bool,
	allow_to: Matcher,
	restrict_to: bool,
	deny_to: Matcher,
	/// `deny_to` has entries: it restricts even when none of them parses.
	restrict_deny_to: bool,
}

impl Compiled {
	pub(super) fn new(
		allow_from: Matcher,
		restrict_from: bool,
		deny_from: Matcher,
		restrict_deny_from: bool,
		allow_to: Matcher,
		restrict_to: bool,
		deny_to: Matcher,
		restrict_deny_to: bool,
	) -> Self {
		Self {
			allow_from,
			restrict_from,
			deny_from,
			restrict_deny_from,
			allow_to,
			restrict_to,
			deny_to,
			restrict_deny_to,
		}
	}

	/// Whether no list restricts anything.
	pub fn is_empty(&self) -> bool {
		!self.restrict_from
			&& !self.restrict_to
			&& !self.restrict_deny_from
			&& !self.restrict_deny_to
			&& self.deny_from.is_empty()
			&& self.deny_to.is_empty()
	}

	/// Whether mail from the envelope sender `sender` is refused for the
	/// address these rules belong to: a `deny_from` entry names it, or
	/// `allow_from` has entries and none names it (or `deny_from` has entries
	/// and none parses). The null reverse path
	/// matches no entry, so a bounce is refused by a non-empty `allow_from`.
	pub fn refuses_sender(&self, sender: &str) -> bool {
		self.deny_from.matches(sender)
			|| (self.restrict_from && !self.allow_from.matches(sender))
			|| (self.restrict_deny_from && self.deny_from.is_empty())
	}

	/// Whether the sender must also have been verified (SPF or DKIM passed,
	/// or a local account signed in) before its mail is accepted: true
	/// exactly when `allow_from` has entries, because an envelope sender
	/// that is on the list is only a claim.
	pub fn needs_verified_sender(&self) -> bool {
		self.restrict_from
	}

	/// Whether the account these rules belong to may not send to
	/// `recipient`: a `deny_to` entry names it, or `allow_to` has entries
	/// and none names it.
	pub fn refuses_recipient(&self, recipient: &str) -> bool {
		self.deny_to.matches(recipient)
			|| (self.restrict_to && !self.allow_to.matches(recipient))
			|| (self.restrict_deny_to && self.deny_to.is_empty())
	}

	/// Like [`Compiled::refuses_recipient`], and also refused when a `deny_to`
	/// entry names any of `destinations`, the addresses that mail written to
	/// `recipient` is really delivered to. The `allow_to` list is judged on the
	/// address as written only: an address a list admits must not stop being
	/// admitted because of where it leads.
	pub fn refuses_recipient_reaching(&self, recipient: &str, destinations: &[String]) -> bool {
		self.refuses_recipient(recipient)
			|| destinations
				.iter()
				.any(|destination| self.deny_to.matches(destination))
	}
}
