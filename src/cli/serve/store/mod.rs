//! The account store `serve` opens from the static config. Its own function
//! so the submission-limit regression tests open the store exactly the way
//! the server does: the per-domain submission limits once went missing from
//! this chain (#802) and nothing noticed.

use crate::config::Config;
use crate::directory_store::AccountStore;

/// Open the account store for `config`: the static accounts, domains and
/// aliases, with the disabled domains, the per-domain quotas and the
/// per-domain submission limits that every directory rebuilt from it carries.
pub(super) fn open_account_store(config: &Config) -> std::io::Result<AccountStore> {
	if let Some(notice) = masked_off_notice(config.masked_addresses_max) {
		tracing::warn!("{notice}");
	}
	let store = AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map_err(|error| std::io::Error::other(error.to_string()))?
	.with_server_name(config.hostname.clone())
	.with_disabled_domains(config.disabled_domains.clone())
	.with_send_off_domains(config.receive_only_domains.clone())
	.with_domain_quotas(config.domain_quotas.clone())
	.with_domain_submission_limits(config.domain_submission_limits.clone())
	.with_aliases(config.alias.clone())
	.with_masked_max(config.masked_addresses_max)
	.with_limits(crate::limits::Limits::shared(config));
	log_account_ids(&store, &config.data_dir);
	Ok(store)
}

/// Give every account its identifier (see [`crate::directory_store::AccountId`]).
/// The log pseudonym of an account is derived from it, so a failure is logged
/// and the server starts anyway: the accounts that keep no identifier are
/// logged under the name-derived pseudonym until the next start.
fn log_account_ids(store: &AccountStore, data_dir: &std::path::Path) {
	match store.assign_account_ids() {
		Ok(summary) if summary.changed() => tracing::info!(
			assigned = summary.assigned,
			replaced = summary.replaced,
			retired = summary.retired,
			restored = summary.restored,
			markers = summary.markers,
			"account identifiers updated"
		),
		Ok(_) => {}
		Err(error) => {
			store.note_ids_incomplete();
			tracing::error!(
				%error,
				"cannot assign the account identifiers; accounts cannot be created or removed until account-ids.toml is repaired. {}",
				crate::directory_store::account_layout::repair(data_dir)
			);
		}
	}
}

/// What to tell the operator when `masked_addresses_max` is 0. An older
/// release read 0 as "no cap"; it now turns masked addresses off, so a
/// config written for the old meaning would lose the feature without a word.
fn masked_off_notice(max: usize) -> Option<&'static str> {
	(max == 0).then_some(
		"masked_addresses_max = 0 turns masked addresses off: every request to create one is refused. Releases before this one read 0 as no limit; remove the line for the default of 100, or set the number you want",
	)
}

#[cfg(test)]
mod tests;
