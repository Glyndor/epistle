//! The `app_passwords` area: the app passwords nothing has signed in with for
//! 180 days. It reads the credential files and the last-use record and only
//! warns. It names no client address.

use super::Ctx;
use super::report::{AreaReport, Item, Level};
use crate::config::Config;
use crate::directory_store::app_passwords::last_use::Uses;
use crate::directory_store::{AccountStore, AppPasswordStore};

/// Report each app password that has been unused.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	let config = match ctx.loaded() {
		Ok(config) => config.clone(),
		Err(report) => return report,
	};
	let now = ctx
		.now
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	let unused = match ctx.blocking(move || unused(&config, now)).await {
		Ok(Ok(unused)) => unused,
		_ => return AreaReport::single(Level::Warn, "cannot read the app passwords"),
	};
	let items: Vec<Item> = unused
		.into_iter()
		.map(|(account, label)| {
			Item::new(
				format!("{account} {label}"),
				Level::Warn,
				"no sign-in for 180 days: revoke it if nothing uses it",
			)
		})
		.collect();
	let summary = if items.is_empty() {
		"no app password has been unused for 180 days".to_string()
	} else {
		format!("{} app password(s) unused for 180 days", items.len())
	};
	AreaReport::from_items(items, summary)
}

/// The `(account, label)` of each unused app password its account still holds.
fn unused(config: &Config, now: u64) -> Result<Vec<(String, String)>, String> {
	let passwords = AppPasswordStore::open(&config.data_dir).map_err(|error| error.to_string())?;
	if passwords.entries().next().is_none() {
		return Ok(Vec::new());
	}
	let accounts = AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map_err(|error| error.to_string())?;
	let uses = Uses::load(&config.data_dir).map_err(|error| error.to_string())?;
	Ok(passwords
		.list_held(|name| accounts.account_id(name))
		.into_iter()
		.filter(|(account, label, ..)| {
			passwords
				.for_account(account)
				.iter()
				.find(|app| app.label == *label)
				.is_some_and(|app| uses.unused(account, app, now))
		})
		.map(|(account, label, ..)| (account, label))
		.collect())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::directory_store::AppPassword;
	use crate::directory_store::app_passwords::last_use::UNUSED_AFTER_SECS;

	#[test]
	fn only_what_has_been_idle_for_180_days_is_listed() {
		let dir = tempfile::tempdir().expect("tempdir");
		let now = 1_000 + UNUSED_AFTER_SECS;
		let mut store = AppPasswordStore::open(dir.path()).expect("open");
		for (label, created_at) in [("old", 1_000), ("new", now - 1)] {
			store
				.add(
					"alice",
					AppPassword {
						label: label.to_string(),
						hash: "$argon2id$placeholder".to_string(),
						number: 0,
						rotated_from: 0,
						expires_at: None,
						ip_cidr: None,
						save_sent: None,
						account_id: None,
						protocols: None,
						created_at: Some(created_at),
					},
				)
				.expect("add");
		}
		let config: Config = toml::from_str(&format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
			dir.path()
		))
		.expect("config");
		assert_eq!(
			unused(&config, now),
			Ok(vec![("alice".to_string(), "old".to_string())])
		);
		// A history that cannot be understood lists nothing as unused.
		std::fs::write(dir.path().join("app_password_use.json"), "not json").expect("write");
		assert!(unused(&config, now).is_err());
	}
}
