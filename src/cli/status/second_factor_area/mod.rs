//! The `second_factor` area: the accounts with few recovery codes left, and a
//! record of second factors that cannot be read. It reads the configuration and
//! the account files and only warns.

use super::Ctx;
use super::report::{AreaReport, Item, Level};
use crate::config::Config;
use crate::directory_store::{AccountStore, LOW_RECOVERY_CODES};

/// Report each account that has used up all but a few of its recovery codes.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	let config = match ctx.loaded() {
		Ok(config) => config.clone(),
		Err(report) => return report,
	};
	ctx.blocking(move || evaluate(&config))
		.await
		.unwrap_or_else(|_| {
			AreaReport::single(Level::Warn, "cannot read the second-factor records")
		})
}

/// Evaluate the second factors of the accounts of `config`.
fn evaluate(config: &Config) -> AreaReport {
	let store = match AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	) {
		Ok(store) => store,
		Err(_) => return AreaReport::single(Level::Warn, "cannot read the accounts"),
	};
	let mut items = Vec::new();
	// A sealed secret is opened to find its codes. Without the key the accounts
	// whose secret is not sealed are still counted.
	let mut key_missing = false;
	let store = match crate::storage::MessageCrypto::from_full_config(config) {
		Ok(crypto) => store.with_crypto(crypto),
		Err(error) => {
			key_missing = true;
			let detail = format!(
				"cannot be loaded, so the recovery codes of sealed second factors cannot be \
				 counted: {error}"
			);
			items.push(Item::new("encryption key", Level::Warn, detail));
			store
		}
	};
	let mut low = 0;
	let mut unreadable = None;
	for (name, _, _) in store.account_views() {
		if !key_missing && store.factor_secret_unreadable(&name) {
			let detail = "has a second factor that the key in force cannot open, so its \
			              recovery codes cannot be counted";
			items.push(Item::new(name, Level::Warn, detail));
			continue;
		}
		match store.recovery_codes(&name) {
			Ok(Some((left, _))) if left <= LOW_RECOVERY_CODES => {
				let detail = format!(
					"has {left} recovery code(s) left: make a new set with \
					 `epistle account 2fa recovery regenerate`"
				);
				low += 1;
				items.push(Item::new(name.clone(), Level::Warn, detail));
			}
			Ok(_) => {}
			// A file that reads leaves the fault with this account's own set.
			Err(error) => match store.factor_ledger().check() {
				Ok(()) => items.push(Item::new(name.clone(), Level::Warn, error.to_string())),
				Err(_) => unreadable = Some(error),
			},
		}
	}
	let mut summary = if low > 0 {
		format!("{low} account(s) low on recovery codes")
	} else if items.is_empty() {
		"no account is low on recovery codes".to_string()
	} else {
		"some recovery codes cannot be counted".to_string()
	};
	if let Some(error) = unreadable {
		summary = format!("{summary}; the second-factor records cannot be read");
		let detail = format!("cannot be read, so sign-ins that need a code are refused: {error}");
		items.push(Item::new(
			crate::directory_store::SECOND_FACTOR_FILE,
			Level::Warn,
			detail,
		));
	}
	AreaReport::from_items(items, summary)
}
