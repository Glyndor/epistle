//! Recipient resolution: what an address names (an account, an alias, a
//! masked address, a sub-address, a catch-all), and where it is finally
//! delivered, with the address each copy is delivered as. Kept apart from
//! `mod.rs`, which holds the lookup tables.

use super::{Directory, Resolution};
use crate::smtp::address::Address;
use crate::util::address::normalize;

impl Directory {
	/// Name the server (lowercased), so mail to `postmaster` at it is
	/// accepted although it is not a hosted domain.
	pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
		let name = name.into().to_ascii_lowercase();
		self.server_name = (!name.is_empty()).then_some(name);
		self
	}

	/// Switch off hosted domains (lowercased to match resolution).
	pub fn with_disabled_domains(mut self, domains: impl IntoIterator<Item = String>) -> Self {
		self.disabled_domains = domains
			.into_iter()
			.map(|domain| domain.to_ascii_lowercase())
			.collect();
		self
	}

	/// Whether `domain` is switched off.
	pub(super) fn domain_disabled(&self, domain: &str) -> bool {
		self.disabled_domains.contains(&domain.to_ascii_lowercase())
	}

	/// The account whose own address is `address`, and nothing else: an alias
	/// of a hosted domain counts, but a catch-all, a masked address, a
	/// multi-target alias and a sub-address do not. For an identity that a
	/// foreign party vouched for, where a near match must not open a mailbox.
	pub fn resolve_exact(&self, address: &Address) -> Option<String> {
		let domain = self
			.domain_aliases
			.get(address.domain())
			.map(String::as_str)
			.unwrap_or(address.domain());
		if !self.domains.contains(domain) || self.disabled_domains.contains(domain) {
			return None;
		}
		let key = normalize(&format!("{}@{domain}", address.local_part()));
		self.accounts_by_address.get(&key).cloned()
	}

	/// Attach the identifier of each account that holds one, as
	/// `(account, id)`.
	pub fn with_account_ids(
		mut self,
		ids: impl IntoIterator<Item = (String, crate::directory_store::AccountId)>,
	) -> Self {
		self.account_ids = ids
			.into_iter()
			.map(|(account, id)| (account.to_ascii_lowercase(), id))
			.collect();
		self
	}

	/// Whether a token that names `claimed` as the identifier of its account
	/// is the token of the account `account` is now: both hold the same one,
	/// or neither holds one (an account of an external directory). A token
	/// with none for an account that holds one is refused, as is one with an
	/// identifier for an account that holds none.
	pub fn holds_identity(
		&self,
		account: &str,
		claimed: Option<crate::directory_store::AccountId>,
	) -> bool {
		self.account_ids.get(&account.to_ascii_lowercase()).copied() == claimed
	}

	/// The account called `name`, when it exists and can hold a password.
	pub fn named_account(&self, name: &str) -> Option<String> {
		let name = name.to_ascii_lowercase();
		self.password_hashes.contains_key(&name).then_some(name)
	}

	/// Whether `address` is switched off for now: its domain is, or it is a
	/// masked address that is. Either can be switched on again, so a
	/// recipient that does not resolve for this reason is not gone for good.
	pub fn is_paused(&self, address: &Address) -> bool {
		self.disabled_domains
			.contains(self.canonical_domain(address))
			|| self.is_paused_mask(address)
	}

	/// Whether `address` is a masked address held by an earlier account.
	pub(super) fn is_refused_mask(&self, address: &Address) -> bool {
		let domain = self.canonical_domain(address);
		self.masked_rejected
			.contains(&normalize(&format!("{}@{domain}", address.local_part())))
	}

	/// Whether `address` is a masked address its owner switched off.
	pub(super) fn is_paused_mask(&self, address: &Address) -> bool {
		let domain = self.canonical_domain(address);
		self.masked_paused
			.contains(&normalize(&format!("{}@{domain}", address.local_part())))
	}

	/// The error for a local recipient that no longer resolves: gone for
	/// good, unless it is only switched off. `recipient` is the address the
	/// client wrote; a gone one carries it as it is.
	pub fn unresolved(&self, address: &Address, recipient: String) -> crate::smtp::sink::SinkError {
		match self.is_paused(address) {
			true => crate::smtp::sink::SinkError::Unavailable(format!(
				"recipient {recipient} is switched off for now"
			)),
			false => crate::smtp::sink::SinkError::Gone(recipient),
		}
	}

	/// Resolve a validated address as a recipient: what the mail addressed to
	/// it reaches. An account whose receiving is switched off resolves like an
	/// address that does not exist, whichever way the address named it (its own
	/// address, a sub-address, a masked address, a catch-all), so the mail is
	/// not handed to another account by falling through to a catch-all. An
	/// alias loses those members; one left with none by that is unknown.
	///
	/// A login by address is not a recipient: see `Directory::resolve_identity`.
	pub fn resolve(&self, address: &Address) -> Resolution {
		let address = self.routed(address);
		match self.resolve_identity(&address) {
			Resolution::Account(account) if !self.receives(&account) => Resolution::UnknownUser,
			Resolution::Alias(accounts) => {
				let kept: Vec<String> = accounts
					.iter()
					.filter(|account| self.receives(account))
					.cloned()
					.collect();
				if kept.is_empty() && !accounts.is_empty() {
					Resolution::UnknownUser
				} else {
					Resolution::Alias(kept)
				}
			}
			other => other,
		}
	}

	/// The address a recipient is resolved as. RFC 5321 section 4.5.1 makes
	/// `postmaster` mandatory at every domain the server answers for: at the
	/// server's own name and at a hosted domain that has no `postmaster`
	/// address of its own, the mail goes where the first hosted domain's
	/// `postmaster` goes (domains in alphabetical order, switched-off ones
	/// skipped). Any other address resolves as itself. A login is not a
	/// recipient and never takes this route.
	fn routed(&self, address: &Address) -> Address {
		let unchanged = || address.clone();
		if !address.local_part().eq_ignore_ascii_case("postmaster") {
			return unchanged();
		}
		let domain = self
			.domain_aliases
			.get(address.domain())
			.map(String::as_str)
			.unwrap_or(address.domain());
		let named = self.server_name.as_deref() == Some(domain);
		if !named && !self.domains.contains(domain) {
			return unchanged();
		}
		if !matches!(
			self.resolve_identity(address),
			Resolution::NotLocal | Resolution::UnknownUser
		) || self.disabled_domains.contains(domain)
		{
			return unchanged();
		}
		let mut domains: Vec<&String> = self.domains.iter().collect();
		domains.sort();
		domains
			.into_iter()
			.filter(|candidate| !self.disabled_domains.contains(*candidate))
			.filter_map(|candidate| Address::parse(&format!("postmaster@{candidate}")).ok())
			.find(|candidate| {
				!matches!(
					self.resolve_identity(candidate),
					Resolution::NotLocal | Resolution::UnknownUser
				)
			})
			.unwrap_or_else(unchanged)
	}

	/// Resolve a validated address to what it names, whatever the receiving
	/// switch says. For identity (a login by address, SCRAM), where an account
	/// that sends and does not receive must still sign in as itself.
	pub(super) fn resolve_identity(&self, address: &Address) -> Resolution {
		let domain = self.canonical_domain(address);
		if !self.domains.contains(domain) {
			return Resolution::NotLocal;
		}
		// A switched-off domain answers like a user that never existed, so
		// the reply gives away nothing about the accounts behind it.
		if self.disabled_domains.contains(domain) {
			return Resolution::UnknownUser;
		}
		self.resolve_hosted(address.local_part(), domain)
	}

	/// The domain `address` names, with a domain alias mapped to its target.
	fn canonical_domain<'a>(&'a self, address: &'a Address) -> &'a str {
		self.domain_aliases
			.get(address.domain())
			.map(String::as_str)
			.unwrap_or(address.domain())
	}

	/// What `address` names, even on a switched-off domain. Only for deciding
	/// who owns a login; nothing is delivered or signed in from this answer.
	pub(super) fn resolve_owner(&self, address: &Address) -> Resolution {
		let domain = self.canonical_domain(address);
		if !self.domains.contains(domain) {
			return Resolution::NotLocal;
		}
		self.resolve_hosted(address.local_part(), domain)
	}

	/// What `local@domain` names on a hosted domain, switched on or not: an
	/// account, an alias, a masked address, a sub-address or a catch-all.
	fn resolve_hosted(&self, local: &str, domain: &str) -> Resolution {
		let key = normalize(&format!("{local}@{domain}"));
		if let Some(account) = self.accounts_by_address.get(&key) {
			return Resolution::Account(account.clone());
		}
		// Multi-target alias: fan out to its member accounts.
		if let Some(spec) = self.aliases.get(&key) {
			let accounts = spec
				.members
				.iter()
				.filter_map(|member| self.accounts_by_address.get(&normalize(member)))
				.cloned()
				.collect();
			return Resolution::Alias(accounts);
		}
		// A masked address of an earlier holder of its account's name is
		// refused here, before the sub-address and the catch-all, which would
		// hand the mail to another account.
		if self.masked_rejected.contains(&key) {
			return Resolution::UnknownUser;
		}
		// A mask switched off stops here: it must not fall through to a
		// sub-address or a catch-all, which may belong to someone else.
		if self.masked_paused.contains(&key) {
			return Resolution::UnknownUser;
		}
		// Enabled masked email address: deliver to its owner. Disabled masks
		// are absent here, so they reject identically to unknown users.
		if let Some(account) = self.masked_by_address.get(&key) {
			return Resolution::Account(account.clone());
		}
		// Sub-addressing: strip the tag and retry the base address.
		if let Some(base) = self.strip_subaddress(local, domain)
			&& let Some(account) = self.accounts_by_address.get(&base)
		{
			return Resolution::Account(account.clone());
		}
		// Catch-all: a domain may funnel its unknown local users to one account.
		if let Some(account) = self.catch_all.get(domain) {
			return Resolution::Account(account.clone());
		}
		Resolution::UnknownUser
	}

	/// The base `local@domain` key (lowercased) once the earliest sub-address
	/// separator and everything after it are removed, or `None` if the
	/// local part carries no tag.
	pub(super) fn strip_subaddress(&self, local: &str, domain: &str) -> Option<String> {
		let cut = self
			.subaddress_separators
			.iter()
			.filter_map(|sep| local.find(*sep))
			.min()?;
		// A leading separator (e.g. `+tag`) leaves no base local-part.
		if cut == 0 {
			return None;
		}
		Some(normalize(&format!("{}@{}", &local[..cut], domain)))
	}

	/// The canonical address (lowercased) of the alias a recipient was
	/// named by when it is a multi-target alias, which the copy of each
	/// member records in `X-Epistle-Alias`; `None` for an account, a masked
	/// address, a sub-address or a catch-all, whose copy already names the
	/// address in `Delivered-To`, and `None` for a `postmaster` the server
	/// routed to another domain's postmaster, which the envelope did not
	/// name as an alias at all.
	pub fn alias_address(&self, address: &Address) -> Option<String> {
		// `postmaster` is routed to the first hosted domain that has one
		// (RFC 5321 section 4.5.1). The envelope named a special address,
		// not an alias, so the copy records no alias.
		let routed = self.routed(address);
		if routed != *address {
			return None;
		}
		if !matches!(self.resolve(&routed), Resolution::Alias(_)) {
			return None;
		}
		// The address the directory keys the alias by, with the domain
		// alias already resolved: mail to `team@alias.example` reaches the
		// alias `team@example.org`, and a program that looks the alias up
		// by the address `/api/v1/aliases` lists finds nothing under the
		// spelling the envelope used.
		let domain = self
			.domain_aliases
			.get(routed.domain())
			.map(String::as_str)
			.unwrap_or(routed.domain());
		let key = normalize(&format!("{}@{domain}", routed.local_part()));
		self.aliases.contains_key(&key).then_some(key)
	}

	/// The accounts `address` delivers to, each with the address its copy
	/// is delivered as: a member's own address for a multi-target alias,
	/// `address` itself (lowercased) for everything else that resolves to
	/// an account. `None` when the address is not local or names no one; an
	/// alias whose members all left yields an empty list.
	pub fn final_recipients(&self, address: &Address) -> Option<Vec<(String, String)>> {
		let address = &self.routed(address);
		match self.resolve(address) {
			Resolution::Account(account) => Some(vec![(account, normalize(&address.to_string()))]),
			Resolution::Alias(_) => {
				let domain = self
					.domain_aliases
					.get(address.domain())
					.map(String::as_str)
					.unwrap_or(address.domain());
				let key = normalize(&format!("{}@{domain}", address.local_part()));
				let spec = self.aliases.get(&key)?;
				Some(
					spec.members
						.iter()
						.filter_map(|member| {
							let member = normalize(member);
							let account = self.accounts_by_address.get(&member)?;
							self.receives(account).then(|| (account.clone(), member))
						})
						.collect(),
				)
			}
			Resolution::NotLocal | Resolution::UnknownUser => None,
		}
	}
}
