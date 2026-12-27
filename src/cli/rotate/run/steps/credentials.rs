//! API keys and app passwords: every one gets a new secret.
//!
//! The new secret is kept in the secrets file and its hash in the journal
//! before the store changes. A store write is one atomic rewrite, so after a
//! cut the stored hash is either the old one or the journal's, and the next
//! run applies the journal's hash only when it is not there yet.

use crate::api::ApiKeyStore;
use crate::config::Config;
use crate::directory_store::app_passwords::AppPasswordStore;
use crate::evidence::bindings;

use super::super::journal::{Intent, Kind, Step};
use super::super::secrets::Secrets;

/// One step per API key and per app password, in label order.
pub(super) fn plan(config: &Config) -> Result<Vec<Step>, String> {
	let keys = ApiKeyStore::open(&config.data_dir)
		.map_err(|error| format!("opening the API key store: {error}"))?;
	let mut steps: Vec<Step> = keys
		.keys()
		.iter()
		.map(|key| Step::pending(Kind::ApiKey, &key.label, None))
		.collect();
	let apps = AppPasswordStore::open(&config.data_dir)
		.map_err(|error| format!("opening the app password store: {error}"))?;
	steps.extend(
		apps.list()
			.into_iter()
			.map(|(account, label, ..)| Step::pending(Kind::AppPassword, &label, Some(&account))),
	);
	Ok(steps)
}

/// Make the new secret, keep it, and say which hash it leaves.
pub(super) fn prepare(
	config: &Config,
	step: &Step,
	secrets: &mut Secrets,
) -> Result<Intent, String> {
	let secret =
		crate::cli::generate_secret().ok_or("the system gave no random bytes for a secret")?;
	let intent = match step.kind {
		Kind::ApiKey => Intent::Replace {
			old: api_key_hash(config, &step.item)?,
			new: crate::api::api_keys::sha256_hash(&secret),
		},
		_ => Intent::Replace {
			old: app_password_hash(config, step)?,
			new: crate::smtp::auth::hash_password(&secret)
				.map_err(|error| format!("cannot hash the secret: {error}"))?,
		},
	};
	secrets.put(step.secret_key(), secret)?;
	Ok(intent)
}

/// Whether the store already holds the hash the step decided on.
pub(super) fn landed(config: &Config, step: &Step, new: &str) -> Result<bool, String> {
	Ok(current_hash(config, step)?.as_deref() == Some(new))
}

/// Write the decided hash. The evidence class follows the credential to its
/// new hash: it is bound to the new one before the store changes and dropped
/// from the current one after. The current hash is read here, not taken from
/// the journal, since a sign-in may have rehashed the credential since the
/// step was prepared.
pub(super) fn apply(config: &Config, step: &Step, intent: &Intent) -> Result<(), String> {
	let Intent::Replace { new, .. } = intent else {
		return Err(format!("{}: the journal records no hash", step.item));
	};
	let current = current_hash(config, step)?.filter(|current| current != new);
	if let Some(from) = &current {
		let (from, to) = (
			credential_key(step.kind, from),
			credential_key(step.kind, new),
		);
		bindings::update(&config.data_dir, |bindings| {
			if let Some(class) = bindings.credentials.get(&from).copied() {
				bindings.credentials.insert(to, class);
			}
		})
		.map_err(|error| format!("carrying the class over: {error}"))?;
	}
	match step.kind {
		Kind::ApiKey => {
			let mut store = ApiKeyStore::open(&config.data_dir)
				.map_err(|error| format!("opening the API key store: {error}"))?;
			store
				.rotate(&step.item, new.clone())
				.map_err(|error| format!("API key \"{}\": {error}", step.item))?;
		}
		_ => {
			let owner = step.owner.as_deref().unwrap_or_default();
			let mut store = AppPasswordStore::open(&config.data_dir)
				.map_err(|error| format!("opening the app password store: {error}"))?;
			store
				.rotate(owner, &step.item, new.clone())
				.map_err(|error| format!("app password \"{}\" of {owner}: {error}", step.item))?;
		}
	}
	if let Some(from) = &current {
		let from = credential_key(step.kind, from);
		bindings::update(&config.data_dir, |bindings| {
			bindings.credentials.remove(&from);
		})
		.map_err(|error| format!("dropping the old class binding: {error}"))?;
	}
	settle(config, step, intent)
}

/// What is left once the hash is in place: the class binding of the old
/// hash, which is dropped. Doing it twice is harmless.
pub(super) fn settle(config: &Config, step: &Step, intent: &Intent) -> Result<(), String> {
	let (
		Kind::ApiKey | Kind::AppPassword,
		Intent::Replace {
			old: Some(old),
			new,
		},
	) = (step.kind, intent)
	else {
		return Ok(());
	};
	if old == new {
		return Ok(());
	}
	let old = credential_key(step.kind, old);
	bindings::update(&config.data_dir, |bindings| {
		bindings.credentials.remove(&old);
	})
	.map_err(|error| format!("dropping the old class binding: {error}"))
}

/// Whether the credential the step rotates is no longer stored under its
/// label: an API key revoked, or an app password revoked, renamed, or removed
/// with its account, since the run planned it. Such a step is skipped.
pub(super) fn gone(config: &Config, step: &Step) -> Result<bool, String> {
	Ok(current_hash(config, step)?.is_none())
}

/// The class binding of a credential, by the hash the store holds for it.
fn credential_key(kind: Kind, stored: &str) -> String {
	match kind {
		Kind::ApiKey => bindings::api_key_key(stored),
		_ => bindings::app_password_key(stored),
	}
}

/// The hash the store holds now for the credential the step rotates, `None`
/// when there is no such credential.
fn current_hash(config: &Config, step: &Step) -> Result<Option<String>, String> {
	match step.kind {
		Kind::ApiKey => api_key_hash(config, &step.item),
		_ => app_password_hash(config, step),
	}
}

fn api_key_hash(config: &Config, label: &str) -> Result<Option<String>, String> {
	let store = ApiKeyStore::open(&config.data_dir)
		.map_err(|error| format!("opening the API key store: {error}"))?;
	Ok(store.hash_of(label))
}

fn app_password_hash(config: &Config, step: &Step) -> Result<Option<String>, String> {
	let store = AppPasswordStore::open(&config.data_dir)
		.map_err(|error| format!("opening the app password store: {error}"))?;
	let owner = step.owner.as_deref().unwrap_or_default();
	Ok(store
		.for_account(owner)
		.iter()
		.find(|app| app.label == step.item)
		.map(|app| app.hash.clone()))
}
