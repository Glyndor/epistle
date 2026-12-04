//! Automatic suppression: which lists a permanent bounce writes to, for how
//! long, and after how many bounces.
//!
//! A bounce that proves an address does not exist used to suppress it for
//! every sender and for ever, so one customer's typo blocked everyone on the
//! server. The operator now chooses the scopes ([`Rules`]), a lifetime after
//! which the address is tried again, and a threshold of bounces before it is
//! suppressed at all. Entries added by hand never carry a lifetime and are
//! never replaced by an automatic one.
//!
//! The tenant scope is kept under the tenant's identifier
//! ([`TenantId`](crate::tenant_ids::TenantId)), never under a domain or a name:
//! a domain that is removed or moves to another tenant must not hand the
//! entries of its old tenant to whoever owns it next, and a tenant that is
//! renamed or reordered in `mail.toml` keeps its list. Which tenant a sender's
//! domain belongs to now is read, at the check, from `tenants/map` (one
//! `domain<TAB>identifier` line per domain), which the server writes at start
//! from its configuration ([`SuppressionList::publish_tenants`]); a domain it
//! does not list has no tenant scope, and a tenant that is gone has its
//! entries moved to `tenants/orphans/`, never deleted. Tenants without a name
//! have no tenant scope.
//!
//! Releases before the identifiers kept the list under the SHA-256 of the
//! tenant's lower-case name; [`SuppressionList::publish_tenants`] moves such a
//! folder to the identifier's on the first start, and the folder of a tenant
//! it cannot match goes to `tenants/orphans/`.

use std::io;
use std::path::PathBuf;

use super::{
	Suppressed, SuppressionList, digest_name, make_dir, parse_marker, remove_marker, write_marker,
};
use crate::config::{Config, SuppressionScope};
use crate::directory_store::{AccountId, account_folder};
use crate::tenant_ids::{TenantId, TenantIds};

mod folders;
mod revert;
mod tenants;

/// The folder under `tenants/` that keeps the lists of tenants no longer in
/// the configuration. No identifier and no digest is named like this.
const ORPHANS: &str = "orphans";

/// A named tenant as the rules know it.
#[derive(Debug, Clone)]
struct RuleTenant {
	/// What the list of the tenant is kept under.
	id: TenantId,
	/// The tenant's name, lower case: only used to find the folder an older
	/// release kept the list in.
	name: String,
	/// The tenant's domains, lower case.
	domains: Vec<String>,
}

/// What the operator chose for automatic suppression, from `[queue]`.
#[derive(Debug, Clone)]
pub struct Rules {
	scopes: Vec<SuppressionScope>,
	window_secs: u64,
	threshold: u32,
	/// Each named tenant, in the order of the configuration.
	tenants: Vec<RuleTenant>,
}

impl Default for Rules {
	fn default() -> Self {
		Rules {
			scopes: vec![SuppressionScope::Account, SuppressionScope::Tenant],
			window_secs: 0,
			threshold: 1,
			tenants: Vec::new(),
		}
	}
}

impl Rules {
	/// The rules `config` asks for, with the identifiers the registry in its
	/// data directory holds now (see [`TenantIds::resolve`]). The server uses
	/// [`Rules::with_ids`] with the ones it assigned at start.
	pub fn from_config(config: &Config) -> Rules {
		Rules::with_ids(
			config,
			&TenantIds::resolve(&config.data_dir, &config.tenants),
		)
	}

	/// The rules `config` asks for, each named tenant under the identifier
	/// `ids` holds for its position.
	pub fn with_ids(config: &Config, ids: &TenantIds) -> Rules {
		Rules {
			scopes: config.queue.suppression_scopes.clone(),
			window_secs: config.queue.suppression_days.saturating_mul(86_400),
			threshold: config.queue.suppression_threshold,
			tenants: config
				.tenants
				.iter()
				.enumerate()
				.filter_map(|(position, tenant)| {
					Some(RuleTenant {
						id: ids.at(position),
						name: tenant.name.as_ref()?.to_ascii_lowercase(),
						domains: tenant
							.domains
							.iter()
							.map(|domain| domain.to_ascii_lowercase())
							.collect(),
					})
				})
				.collect(),
		}
	}

	/// These rules with automatic entries that last `days` days.
	pub fn lasting(mut self, days: u64) -> Rules {
		self.window_secs = days.saturating_mul(86_400);
		self
	}

	/// Seconds an automatic entry lives, and the window bounces are counted
	/// in. `0` is for ever.
	pub fn window_secs(&self) -> u64 {
		self.window_secs
	}

	/// The identifier of the tenant that owns `domain` (lower case) now.
	pub fn tenant_of(&self, domain: &str) -> Option<TenantId> {
		self.tenants
			.iter()
			.find(|tenant| tenant.domains.iter().any(|candidate| candidate == domain))
			.map(|tenant| tenant.id)
	}
}

/// The list an entry was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
	/// The shared list.
	Server,
	/// The list of the sender's tenant.
	Tenant,
	/// The list of the sending account.
	Account,
}

/// The marker at `path` when it still blocks at `now`. A file that is not
/// there is `None`; one that cannot be read, or that holds no entry, is an
/// error.
fn read_active(path: &std::path::Path, now: u64) -> io::Result<Option<Suppressed>> {
	let text = match std::fs::read_to_string(path) {
		Ok(text) => text,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	let entry = parse_marker(&text).ok_or_else(|| {
		io::Error::new(
			io::ErrorKind::InvalidData,
			"a suppression marker is not a readable entry",
		)
	})?;
	Ok(Some(entry).filter(|entry| entry.active_at(now)))
}

fn domain_of(sender: &str) -> Option<String> {
	sender
		.rsplit_once('@')
		.map(|(_, domain)| domain.to_ascii_lowercase())
}

impl Suppressed {
	/// Whether the entry still blocks at `now`: one with no lifetime always
	/// does.
	pub fn active_at(&self, now: u64) -> bool {
		self.until.is_none_or(|until| now < until)
	}
}

/// The content of a marker an automatic suppression writes: the usual two
/// lines and a third saying it is automatic and when it ends (`0` never).
fn automatic_marker(address: &str, reason: &str, now: u64, until: u64) -> String {
	format!("{}auto\t{until}\n", super::marker(address, reason, now))
}

impl SuppressionList {
	/// The bounce counts of one sender, one file per address.
	fn pending_dir(&self, sender: &str) -> PathBuf {
		self.dir.join("pending").join(digest_name(sender))
	}

	/// The entry that stops mail from `sender` to `address` at `now`, and the
	/// list it is in: the shared list, the sender's tenant (through its
	/// domain) or the sender's list. An entry past its lifetime does not
	/// block, whatever is still on disk.
	///
	/// The sender's list is named by the sender's address, which accounts
	/// can share and which outlives whoever holds the account name, so it
	/// belongs to the address and not to an account: it is read whoever holds
	/// the name now, and a change of holder never sets it aside.
	///
	/// Only a marker or a map that is not there means "not suppressed". A
	/// list that cannot be read, or a marker that is not an entry, is an
	/// error: the caller must not send on the strength of an answer it could
	/// not get.
	pub fn try_blocking(
		&self,
		sender: &str,
		address: &str,
		now: u64,
	) -> io::Result<Option<(Origin, Suppressed)>> {
		let file = digest_name(address);
		if let Some(entry) = read_active(&self.path(address), now)? {
			return Ok(Some((Origin::Server, entry)));
		}
		if let Some(domain) = domain_of(sender)
			&& let Some(tenant) = self.try_tenant_of_domain(&domain)?
			&& let Some(entry) = read_active(&self.tenant_dir(tenant).join(&file), now)?
		{
			return Ok(Some((Origin::Tenant, entry)));
		}
		if !sender.is_empty()
			&& let Some(entry) = read_active(&self.account_dir(sender).join(&file), now)?
		{
			return Ok(Some((Origin::Account, entry)));
		}
		Ok(None)
	}

	/// Whether mail from `sender` to `address` is stopped at `now`; an error
	/// when the lists cannot be checked (see [`SuppressionList::try_blocking`]).
	/// The one answer every sending path uses, so the scopes and the lifetime
	/// cannot differ between them.
	pub fn try_is_blocked(&self, sender: &str, address: &str, now: u64) -> io::Result<bool> {
		self.try_blocking(sender, address, now)
			.map(|found| found.is_some())
	}

	/// Whether mail to `address` is stopped for any of `senders` at `now`; an
	/// error as soon as one of the lists cannot be checked.
	pub fn try_is_blocked_for<S: AsRef<str>>(
		&self,
		senders: &[S],
		address: &str,
		now: u64,
	) -> io::Result<bool> {
		for sender in senders {
			if self.try_is_blocked(sender.as_ref(), address, now)? {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// [`SuppressionList::try_is_blocked`] for a caller that cannot carry an
	/// error: a list that cannot be checked counts as blocking.
	pub fn is_blocked(&self, sender: &str, address: &str, now: u64) -> bool {
		self.try_is_blocked(sender, address, now).unwrap_or(true)
	}

	/// Record a permanent bounce of mail from `sender` to `address`, with the
	/// remote reply that proved the address bad. Below the threshold it only
	/// counts; at it, the address is suppressed in each scope of `rules` with
	/// the lifetime of `rules`. Returns whether the address was suppressed.
	pub fn record_bounce(
		&self,
		rules: &Rules,
		sender: &str,
		address: &str,
		reason: &str,
		now: u64,
	) -> io::Result<bool> {
		self.record_bounce_as(rules, None, sender, address, reason, now)
	}

	/// `record_bounce` for mail that the local account
	/// `account` sent from `sender`. The sender's list is named by the sender
	/// and belongs to the address, not to the account: it is never tagged and
	/// never set aside, so a new holder of the account name adds to it and it
	/// keeps blocking. Only the bounce counts are the account's: they are
	/// tagged with the identifier it holds now, and the counts a previous
	/// owner of the name left are set aside instead of being added to.
	/// Without an account nothing is tagged. A registry or a tag that cannot
	/// be read is an error and nothing is written.
	pub fn record_bounce_as(
		&self,
		rules: &Rules,
		account: Option<&str>,
		sender: &str,
		address: &str,
		reason: &str,
		now: u64,
	) -> io::Result<bool> {
		let (current, _lock) = match account {
			Some(account) if !sender.is_empty() => (
				account_folder::current_id(&self.data_dir, account)?,
				Some(self.lock_folder(&self.account_dir(sender))?),
			),
			_ => (None, None),
		};
		if !self.threshold_reached(rules, sender, address, now, current)? {
			return Ok(false);
		}
		let until = match rules.window_secs {
			0 => 0,
			window => now.saturating_add(window),
		};
		let content = automatic_marker(address, reason, now, until);
		for scope in &rules.scopes {
			match scope {
				SuppressionScope::Server => self.write_automatic(&self.path(address), &content)?,
				SuppressionScope::Account if !sender.is_empty() => {
					let dir = self.account_dir(sender);
					make_dir(&dir)?;
					self.write_automatic(&dir.join(digest_name(address)), &content)?;
				}
				SuppressionScope::Tenant => {
					let Some(tenant) = domain_of(sender)
						.as_deref()
						.and_then(|domain| rules.tenant_of(domain))
					else {
						continue;
					};
					let dir = self.tenant_dir(tenant);
					make_dir(&dir)?;
					self.write_automatic(&dir.join(digest_name(address)), &content)?;
				}
				SuppressionScope::Account => {}
			}
		}
		Ok(true)
	}

	/// Write an automatic marker unless the address was put there by hand: a
	/// manual entry never expires, and a bounce must not give it a lifetime.
	fn write_automatic(&self, path: &std::path::Path, content: &str) -> io::Result<()> {
		let manual = std::fs::read_to_string(path)
			.ok()
			.as_deref()
			.and_then(parse_marker)
			.is_some_and(|existing| !existing.automatic);
		if manual {
			return Ok(());
		}
		write_marker(path, content)
	}

	/// Count this bounce and say whether the threshold is reached. The counts
	/// live apart from the entries, per sender and address, and only bounces
	/// inside the window count when the operator set one. They are tagged with
	/// `current`, the identifier of the account that sent the mail, as the
	/// folder of the sender's list is: the counts of a previous owner of the
	/// name are set aside, not added to. The caller holds the lock of the
	/// sender's folder.
	fn threshold_reached(
		&self,
		rules: &Rules,
		sender: &str,
		address: &str,
		now: u64,
		current: Option<AccountId>,
	) -> io::Result<bool> {
		let threshold = usize::try_from(rules.threshold).unwrap_or(usize::MAX);
		if threshold <= 1 {
			return Ok(true);
		}
		let dir = self.pending_dir(sender);
		make_dir(&dir)?;
		account_folder::claim_as(&self.data_dir, &self.orphans(), &dir, current)?;
		let file = dir.join(digest_name(address));
		let mut times: Vec<u64> = std::fs::read_to_string(&file)
			.unwrap_or_default()
			.lines()
			.filter_map(|line| line.trim().parse().ok())
			.collect();
		if rules.window_secs > 0 {
			times.retain(|time| now.saturating_sub(*time) < rules.window_secs);
		}
		times.push(now);
		if times.len() >= threshold {
			return remove_marker(&file).map(|()| true);
		}
		let text: String = times.iter().map(|time| format!("{time}\n")).collect();
		write_marker(&file, text).map(|()| false)
	}

	/// Remove the automatic entries whose lifetime ended and the bounce counts
	/// that fell out of the window, at most `cap` of them, and return how many.
	/// An automatic entry written while there was no lifetime gets one counted
	/// from its own date, when there is one now.
	/// The caller owns the clock: this deletes, so `now` must be one the time
	/// reference believes.
	pub fn sweep_expired(&self, rules: &Rules, now: u64, cap: usize) -> usize {
		let mut removed = 0;
		// Each list with whether it is the folder of an account, which a writer
		// may be setting aside while it is swept: that one is swept under its lock.
		let mut lists = vec![(self.dir.clone(), false)];
		for parent in ["accounts", "tenants"] {
			if let Ok(entries) =
				crate::util::fs_walk::rooted::read_dir(&self.data_dir, self.dir.join(parent))
			{
				lists.extend(
					entries
						.flatten()
						.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
						.map(|entry| (entry.path(), parent == "accounts")),
				);
			}
		}
		for (list, of_account) in lists {
			let _lock = if of_account {
				match account_folder::lock(&list) {
					Ok(lock) => Some(lock),
					Err(_) => continue,
				}
			} else {
				None
			};
			let Ok(entries) = crate::util::fs_walk::rooted::read_dir(&self.data_dir, &list) else {
				continue;
			};
			for entry in entries.flatten() {
				if removed >= cap {
					return removed;
				}
				if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
					continue;
				}
				let path = entry.path();
				let Some(parsed) = std::fs::read_to_string(&path)
					.ok()
					.as_deref()
					.and_then(parse_marker)
					.filter(|parsed| parsed.automatic)
				else {
					continue;
				};
				let end = parsed.until.or_else(|| {
					parsed
						.since
						.filter(|_| rules.window_secs > 0)
						.map(|since| since.saturating_add(rules.window_secs))
				});
				let Some(end) = end else {
					continue;
				};
				if now >= end {
					if remove_marker(&path).is_ok() {
						removed += 1;
					}
				} else if parsed.until.is_none()
					&& let Some(since) = parsed.since
				{
					// Not counted: nothing is removed, and the next pass
					// finds the end written.
					let reason = parsed.reason.as_deref().unwrap_or_default();
					let _ = self.write_automatic(
						&path,
						&automatic_marker(&parsed.address, reason, since, end),
					);
				}
			}
		}
		if rules.window_secs > 0
			&& let Ok(senders) =
				crate::util::fs_walk::rooted::read_dir(&self.data_dir, self.dir.join("pending"))
		{
			for sender in senders.flatten() {
				// A tag beside a folder of counts is not one, and the counts are
				// held by the lock of the sender's folder.
				if !sender.file_type().is_ok_and(|kind| kind.is_dir()) {
					continue;
				}
				let Ok(_lock) =
					self.lock_folder(&self.dir.join("accounts").join(sender.file_name()))
				else {
					continue;
				};
				let Ok(entries) =
					crate::util::fs_walk::rooted::read_dir(&self.data_dir, sender.path())
				else {
					continue;
				};
				for entry in entries.flatten() {
					if removed >= cap {
						return removed;
					}
					let newest = std::fs::read_to_string(entry.path())
						.unwrap_or_default()
						.lines()
						.filter_map(|line| line.trim().parse::<u64>().ok())
						.max()
						.unwrap_or(0);
					if now.saturating_sub(newest) >= rules.window_secs
						&& remove_marker(&entry.path()).is_ok()
					{
						removed += 1;
					}
				}
				// An emptied sender directory goes too, and its tag; one that
				// still holds counts refuses and stays.
				if std::fs::remove_dir(sender.path()).is_ok() {
					let _ = account_folder::forget(&sender.path());
				}
			}
		}
		removed
	}
}

#[cfg(test)]
mod tests;
