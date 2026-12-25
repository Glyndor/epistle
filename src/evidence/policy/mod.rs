//! Which mail keeps evidence, how much of it, and for how long.
//!
//! A rule applies to one class (or every class) within a scope: the whole
//! server, one tenant, or one account. The most specific rule wins: account
//! before tenant before server, and within a scope a rule for the class
//! before a rule for every class. Without any rule, `transactional` keeps
//! metadata for 365 days and the other classes keep no evidence.
//!
//! `transactional` always keeps evidence: a rule may lengthen it or keep the
//! full message, never turn it off.
//!
//! The rules live in `<evidence>/policy.json`, written by `epistle evidence
//! policy set`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::MailClass;
use super::record::{Retention, RetentionMode};
use crate::directory_store::AccountId;

/// Days kept when no rule says otherwise.
pub const DEFAULT_DAYS: u32 = 365;
/// The longest retention a rule may set (25 years).
pub const MAX_DAYS: u32 = 25 * 366;
/// The most rules the policy may hold.
pub const MAX_RULES: usize = 1024;

const FILE: &str = "policy.json";

/// What a rule keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
	/// No evidence.
	Off,
	/// Records and the hash of each message.
	Metadata,
	/// Records and the exact message bytes.
	Full,
}

/// Where a rule applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "name", rename_all = "snake_case")]
pub enum Scope {
	/// Every account.
	Server,
	/// The accounts of one tenant.
	Tenant(String),
	/// One account.
	Account(String),
}

/// One rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
	/// Where it applies.
	#[serde(flatten)]
	pub scope: Scope,
	/// The class, or `None` for every class.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub class: Option<MailClass>,
	/// The identifier of the account the rule applies to, when the account has
	/// one. `None` for a rule written before the identifier existed.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub account_id: Option<crate::directory_store::AccountId>,
	/// What it keeps.
	pub mode: Mode,
	/// For how long, in days.
	pub days: u32,
}

/// The whole policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
	/// The rules, in no particular order.
	pub rules: Vec<Rule>,
}

impl Scope {
	fn rank(&self) -> u8 {
		match self {
			Scope::Account(_) => 3,
			Scope::Tenant(_) => 2,
			Scope::Server => 1,
		}
	}

	/// Whether the scope covers the account `account` (its name and the
	/// identifier it holds now) in `tenant`. The identifier of the rule that
	/// carries the scope is compared by [`Rule::covers`], which is where both
	/// sides are known.
	fn covers(&self, account: (&str, Option<AccountId>), tenant: Option<&str>) -> bool {
		match self {
			Scope::Server => true,
			Scope::Tenant(name) => tenant.is_some_and(|tenant| tenant.eq_ignore_ascii_case(name)),
			Scope::Account(name) => name.eq_ignore_ascii_case(account.0),
		}
	}
}

impl Rule {
	/// Whether the rule applies to the account `account` (its name and the
	/// identifier it holds now) in `tenant`.
	///
	/// The identifier decides when both sides have one: a rule written for
	/// the account that held the name before does not apply to the account
	/// that holds it now. When either side has none, the name decides, as it
	/// did before the identifier existed.
	fn covers(&self, account: (&str, Option<AccountId>), tenant: Option<&str>) -> bool {
		match &self.scope {
			Scope::Account(name) => {
				name.eq_ignore_ascii_case(account.0)
					&& crate::directory_store::same_holder(self.account_id, account.1)
			}
			Scope::Tenant(_) | Scope::Server => self.scope.covers(account, tenant),
		}
	}
}

impl Policy {
	/// The retention for `class` mail from `account` (in `tenant`), or
	/// `None` when no evidence is kept. The account is named by its name and
	/// by the identifier it holds now: a rule written for another account of
	/// the same name does not apply.
	pub fn retention(
		&self,
		account: (&str, Option<AccountId>),
		tenant: Option<&str>,
		class: MailClass,
	) -> Option<Retention> {
		let best = self
			.rules
			.iter()
			.filter(|rule| rule.class.is_none_or(|wanted| wanted == class))
			.filter(|rule| rule.covers(account, tenant))
			.max_by_key(|rule| (rule.scope.rank(), rule.class.is_some()));
		let (mode, days) = match best {
			Some(rule) => (rule.mode, rule.days),
			None if class == MailClass::Transactional => (Mode::Metadata, DEFAULT_DAYS),
			None => (Mode::Off, 0),
		};
		let (mode, days) = match (mode, class) {
			// A rule for every class cannot switch transactional evidence off.
			(Mode::Off, MailClass::Transactional) => (RetentionMode::Metadata, DEFAULT_DAYS),
			(Mode::Off, _) => return None,
			(Mode::Metadata, _) => (RetentionMode::Metadata, days),
			(Mode::Full, _) => (RetentionMode::Full, days),
		};
		Some(Retention { mode, days })
	}

	/// Check the rules: bounded in number and days, names in the shape of
	/// account and tenant names, no rule turning transactional evidence off.
	pub fn validate(&self) -> Result<(), String> {
		if self.rules.len() > MAX_RULES {
			return Err(format!("at most {MAX_RULES} evidence rules"));
		}
		for rule in &self.rules {
			if rule.mode != Mode::Off && (rule.days == 0 || rule.days > MAX_DAYS) {
				return Err(format!("days must be between 1 and {MAX_DAYS}"));
			}
			if rule.mode == Mode::Off && rule.class == Some(MailClass::Transactional) {
				return Err("transactional mail always keeps evidence".into());
			}
			match &rule.scope {
				Scope::Server => {}
				Scope::Tenant(name) | Scope::Account(name) => {
					if name.is_empty()
						|| name.len() > 254
						|| !name
							.bytes()
							.all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'\\')
					{
						return Err("a tenant or account name is not valid".into());
					}
				}
			}
		}
		Ok(())
	}

	/// Replace the rule for (`scope`, `class`) with `rule`, or add it.
	pub fn set(&mut self, rule: Rule) {
		self.rules
			.retain(|existing| !(existing.scope == rule.scope && existing.class == rule.class));
		self.rules.push(rule);
	}

	/// Whether a rule applies to the account `name` alone, the identifier it
	/// holds now being `current`. A rule written for another account of the
	/// same name is not the account's rule: it does not apply and is left
	/// alone.
	pub fn holds_account(&self, name: &str, current: Option<AccountId>) -> bool {
		self.rules.iter().any(|rule| match &rule.scope {
			Scope::Account(account) => {
				account.eq_ignore_ascii_case(name)
					&& crate::directory_store::same_holder(rule.account_id, current)
			}
			Scope::Tenant(_) | Scope::Server => false,
		})
	}

	/// Drop every rule that applies to the account `name` alone, and say how
	/// many there were. The rules of its tenant and of the server stay, and so
	/// does a rule written for another account of the same name: it is not
	/// this account's rule to drop.
	pub fn remove_account(&mut self, name: &str, current: Option<AccountId>) -> usize {
		let before = self.rules.len();
		self.rules.retain(|rule| match &rule.scope {
			Scope::Account(account) => {
				!(account.eq_ignore_ascii_case(name)
					&& crate::directory_store::same_holder(rule.account_id, current))
			}
			Scope::Tenant(_) | Scope::Server => true,
		});
		before - self.rules.len()
	}
}

/// The policy under `evidence_root`: empty (the defaults) when none was set.
pub fn load(evidence_root: &Path) -> std::io::Result<Policy> {
	let Some(bytes) = super::checkpoint::read_bounded(&evidence_root.join(FILE), 1024 * 1024)?
	else {
		return Ok(Policy::default());
	};
	let policy: Policy = serde_json::from_slice(&bytes)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
	policy
		.validate()
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
	Ok(policy)
}

/// Save `policy` under `evidence_root` after checking it.
pub fn save(evidence_root: &Path, policy: &Policy) -> std::io::Result<()> {
	policy
		.validate()
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
	super::chain::create_private_dir(evidence_root)?;
	let bytes = serde_json::to_vec_pretty(policy).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&evidence_root.join(FILE), &bytes)
}

/// Take the lock every writer of `policy.json` holds from the moment it reads
/// the file to the moment it has written it (and, for the command that
/// records the change in the chain, until that is done too), so that two
/// changes made at once, a removal and a command, both stay. Created under the
/// evidence root, which is made first. Not to be taken again by the holder:
/// [`update`] takes it itself.
pub fn lock(evidence_root: &Path) -> std::io::Result<crate::storage::lock::FileLock> {
	super::chain::create_private_dir(evidence_root)?;
	crate::storage::lock::FileLock::acquire(&crate::storage::locked::lock_path(
		&evidence_root.join(FILE),
	))
}

/// Read the policy, change it with `edit` and write it, all under [`lock`].
/// A policy `edit` refuses (an error) is not written.
pub fn update<R>(
	evidence_root: &Path,
	edit: impl FnOnce(&mut Policy) -> std::io::Result<R>,
) -> std::io::Result<R> {
	let _held = lock(evidence_root)?;
	let mut policy = load(evidence_root)?;
	let result = edit(&mut policy)?;
	save(evidence_root, &policy)?;
	Ok(result)
}

/// Drop the rules of the account `name` from the policy under
/// `evidence_root`, so an account created later with that name does not keep
/// the retention its predecessor was given. The account is named by its name
/// and by the identifier it holds now (`current`): a rule written for another
/// account of the same name is not the account's rule and stays. Returns how
/// many rules went. A policy with none of the account's is neither locked nor
/// written, and a directory with no policy is left as it is.
pub fn forget_account(
	evidence_root: &Path,
	name: &str,
	current: Option<AccountId>,
) -> std::io::Result<usize> {
	if !load(evidence_root)?.holds_account(name, current) {
		return Ok(0);
	}
	update(evidence_root, |policy| {
		Ok(policy.remove_account(name, current))
	})
}

/// Give the rules of the accounts that hold an identifier the one they hold
/// now, and say how many got it. Only the rules of an account that has an
/// identifier and whose rule has none change: a rule that already carries
/// one is never rewritten, and a rule of an account without an identifier
/// keeps none. The file is not written when there is nothing to fill, so a
/// start after the first changes nothing.
pub fn fill_account_ids(
	evidence_root: &Path,
	id_of: impl Fn(&str) -> Option<AccountId>,
) -> std::io::Result<usize> {
	if fill_rules(&mut load(evidence_root)?, &id_of) == 0 {
		return Ok(0);
	}
	let _held = lock(evidence_root)?;
	// The file is read again under the lock: a rule that got its identifier
	// in the meantime keeps it.
	let mut policy = load(evidence_root)?;
	let filled = fill_rules(&mut policy, &id_of);
	if filled > 0 {
		save(evidence_root, &policy)?;
	}
	Ok(filled)
}

/// The rules of the accounts that hold an identifier, given it. How many were
/// changed.
fn fill_rules(policy: &mut Policy, id_of: &impl Fn(&str) -> Option<AccountId>) -> usize {
	let mut filled = 0;
	for rule in &mut policy.rules {
		if rule.account_id.is_some() {
			continue;
		}
		let Scope::Account(name) = &rule.scope else {
			continue;
		};
		let Some(id) = id_of(name) else {
			continue;
		};
		rule.account_id = Some(id);
		filled += 1;
	}
	filled
}

#[cfg(test)]
mod tests;
