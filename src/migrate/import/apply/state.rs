//! Where the domains and aliases of an import go. While `domains.toml` or
//! `address-aliases.toml` exists in the data directory, a started server
//! reads those files and ignores the same lists in the configuration file,
//! so the import adds to them through the commits `epistle domain add` and
//! `epistle alias add` use. Without a state file the configuration file is
//! still the state, and the import writes it there.

use crate::aliases::edit::{Change as AliasChange, NewAlias, Origin};
use crate::config::Config;
use crate::domain::state::{Change as DomainChange, StoredRole, edit as domain_edit};

/// The domains and aliases the import adds to the state files, in plan
/// order, each with the name it is reported under.
#[derive(Debug, Default)]
pub(super) struct Pending {
	domains: Vec<(String, DomainChange)>,
	aliases: Vec<(String, AliasChange)>,
}

impl Pending {
	/// Whether the import adds nothing to the state files.
	pub(super) fn is_empty(&self) -> bool {
		self.domains.is_empty() && self.aliases.is_empty()
	}

	/// Host `name` with the role every domain of the configuration gets and
	/// no key or secret of its own: its DKIM settings come from the
	/// configuration file's `[dkim]` table, as they do without a state file.
	pub(super) fn add_domain(&mut self, name: &str) {
		let change = DomainChange::Add {
			name: name.to_string(),
			role: StoredRole::Full,
			dkim: None,
			srs_secret: None,
		};
		self.domains.push((name.to_string(), change));
	}

	/// Add the alias `address` delivering to `members`.
	pub(super) fn add_alias(&mut self, address: &str, members: Vec<String>, hidden: bool) {
		let change = AliasChange::Add(NewAlias {
			address: address.to_string(),
			members,
			senders: Vec::new(),
			list_id: None,
			hidden,
		});
		self.aliases.push((address.to_string(), change));
	}
}

/// Whether the domain state file of `config`'s data directory exists.
pub(super) fn domains_in_state(config: &Config) -> bool {
	crate::domain::state::path(&config.data_dir).exists()
}

/// Whether the alias state file of `config`'s data directory exists.
pub(super) fn aliases_in_state(config: &Config) -> bool {
	crate::aliases::path(&config.data_dir).exists()
}

/// Refuse, before anything is written, a domain the state file would not
/// take. Aliases are checked when they are written: they may name a domain
/// this import adds, which the state file does not hold until then.
pub(super) fn check(config: &Config, pending: &Pending) -> Result<(), String> {
	for (name, change) in &pending.domains {
		domain_edit::preview(config, change)
			.map_err(|error| format!("domain {name} cannot be added: {error}"))?;
	}
	Ok(())
}

/// Write the pending domains, then the aliases. `config` is the configuration
/// as loaded, which the domain state starts from; `edited` is the
/// configuration as the import edited it, which knows the domains the
/// configuration file gains and so an alias may name them. The first write
/// that fails stops the rest; the error names it.
pub(super) fn commit(config: &Config, edited: &Config, pending: &Pending) -> Result<(), String> {
	for (name, change) in &pending.domains {
		domain_edit::commit(config, change).map_err(|error| {
			format!(
				"domain {name} was not added: {error}; the domains and aliases after it were not added either"
			)
		})?;
	}
	for (address, change) in &pending.aliases {
		crate::aliases::edit::commit(edited, change, &Origin::Operator)
			.map_err(|error| format!("alias {address} was not added: {error}"))?;
	}
	Ok(())
}
