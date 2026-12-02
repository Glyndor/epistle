//! What a policy about recipients judges once an address is known to be local:
//! the addresses the mail can reach and the scopes that apply to each. A rule
//! that names one spelling of an address must not be passed by writing to
//! another that is delivered to the same place.

use super::{Directory, Resolution};
use crate::antispam::scopes::Target;
use crate::smtp::address::Address;
use crate::util::address::normalize;

impl Directory {
	/// The scopes that judge mail addressed to `address`, which `resolution`
	/// found: the domain written, with each account the address delivers to,
	/// and, for a multi-target alias, also the domain of each member's own
	/// address with that member. A member in another domain is held to the
	/// scopes of that domain and of its tenant, so naming the alias does not
	/// avoid them.
	pub fn scope_targets(&self, address: &Address, resolution: &Resolution) -> Vec<Target> {
		let accounts = match resolution {
			Resolution::Account(account) => vec![account.clone()],
			Resolution::Alias(members) => members.clone(),
			_ => Vec::new(),
		};
		let mut targets = Target::of_recipient(address.domain(), &accounts);
		if matches!(resolution, Resolution::Alias(_)) {
			for (account, member) in self.final_recipients(address).unwrap_or_default() {
				let Some((_, domain)) = member.rsplit_once('@') else {
					continue;
				};
				let target = Target {
					domain: domain.to_string(),
					account: Some(account),
				};
				if !targets.contains(&target) {
					targets.push(target);
				}
			}
		}
		targets
	}

	/// The addresses a policy about recipients judges for `address`: the
	/// address as written; for a local one, the address a domain alias stands
	/// for; the member addresses of a multi-target alias; and the base
	/// address of a sub-address, when nothing owns the address as written
	/// (one that an account, an alias or a masked address has explicitly is
	/// judged as itself); and, when it delivers to an account, every address
	/// of that account. An address in a domain this server does not host is
	/// judged as written: its equivalences are not known here.
	pub fn policy_destinations(&self, address: &Address) -> Vec<String> {
		let mut found = vec![address.to_string()];
		let domain = self
			.domain_aliases
			.get(address.domain())
			.map(String::as_str)
			.unwrap_or(address.domain());
		if !self.domains.contains(domain) || self.disabled_domains.contains(domain) {
			return found;
		}
		let local = address.local_part();
		let key = normalize(&format!("{local}@{domain}"));
		include(&mut found, key.clone());
		if let Some(spec) = self.aliases.get(&key) {
			for member in &spec.members {
				include(&mut found, normalize(member));
			}
		} else if !self.accounts_by_address.contains_key(&key)
			&& !self.masked_by_address.contains_key(&key)
			&& let Some(base) = self.strip_subaddress(local, domain)
			&& self.accounts_by_address.contains_key(&base)
		{
			include(&mut found, base);
		}
		// A masked address, a catch-all, a routed postmaster or an alias
		// delivers to accounts whose own addresses are not the one written: a
		// rule about any of them judges the mail too.
		let accounts = match self.resolve(address) {
			Resolution::Account(account) => vec![account],
			Resolution::Alias(members) => members,
			_ => Vec::new(),
		};
		for account in accounts {
			for owned in self.addresses_for(&account) {
				include(&mut found, normalize(&owned));
			}
		}
		found
	}
}

/// Add `candidate` to `found` unless it is there, whatever its case.
fn include(found: &mut Vec<String>, candidate: String) {
	if !found
		.iter()
		.any(|known| known.eq_ignore_ascii_case(&candidate))
	{
		found.push(candidate);
	}
}
