//! The names of the accounts that exist, in every origin the server reads.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::config::Config;

/// How long an external directory gets to answer before the list is given up
/// on. It is well under the minute an area of `epistle status` has, so a
/// directory that does not answer is a warning there, never a cut-off area.
const ORIGIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether an account of `known` takes the same markers as `name`: the
/// correspondent and suppression digests are made from the lowercase name,
/// and suppression also trims it, so `Alice` and ` alice ` both hold the
/// markers of `alice`. The names in the set stay as the origins wrote them.
pub(crate) fn claims(known: &BTreeSet<String>, name: &str) -> bool {
	let target = crate::util::address::normalize(name);
	known
		.iter()
		.any(|existing| crate::util::address::normalize(existing) == target)
}

/// Every account name of the static configuration, `accounts.toml`, the SQL
/// directory and the LDAP directory. An origin that is configured and cannot
/// be read is an error, never a smaller list: a caller that deletes or
/// reports by absence from this set must not act on a part of it.
pub async fn names(config: &Config) -> Result<BTreeSet<String>, String> {
	names_within(config, ORIGIN_TIMEOUT).await
}

/// [`names`] with the time each external directory gets.
pub(crate) async fn names_within(
	config: &Config,
	timeout: Duration,
) -> Result<BTreeSet<String>, String> {
	let mut known: BTreeSet<String> = {
		let store = crate::directory_store::AccountStore::open(
			&config.data_dir,
			config.domains.clone(),
			config.domain_aliases.clone(),
			config.accounts.clone(),
		)
		.map_err(|error| format!("opening the account store: {error}"))?;
		store
			.account_views()
			.into_iter()
			.map(|(name, _, _)| name)
			.collect()
	};
	if let Some(database) = config
		.database
		.as_ref()
		.filter(|database| database.directory)
	{
		let read = async {
			let pool = crate::db::open(
				&database.url,
				database.tls,
				1,
				database.password_file.as_deref(),
			)
			.await
			.map_err(|error| error.to_string())?;
			let accounts = crate::directory_store::load_sql_accounts(&pool)
				.await
				.map_err(|error| error.to_string());
			pool.close().await;
			accounts
		};
		let accounts = tokio::time::timeout(timeout, read)
			.await
			.map_err(|_| "the SQL directory did not answer in time".to_string())?
			.map_err(|error| format!("reading the SQL directory: {error}"))?;
		known.extend(accounts.into_iter().map(|account| account.name));
	}
	if let Some(ldap) = config.ldap.clone() {
		let read =
			tokio::task::spawn_blocking(move || crate::directory_store::load_ldap_accounts(&ldap));
		let accounts = tokio::time::timeout(timeout, read)
			.await
			.map_err(|_| "the LDAP directory did not answer in time".to_string())?
			.map_err(|error| format!("reading the LDAP directory: {error}"))?
			.map_err(|error| format!("reading the LDAP directory: {error}"))?;
		known.extend(accounts.into_iter().map(|account| account.name));
	}
	Ok(known)
}
