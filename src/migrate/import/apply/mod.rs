//! Turning a [`Plan`] into domains, aliases and DKIM settings in the
//! configuration file, key files, and disabled accounts.
//!
//! [`prepare`] decides everything and validates the edited configuration
//! without writing; `--dry-run` stops there. [`apply`] then writes in an
//! order that leaves the server usable if it stops halfway: key files, the
//! configuration, the password file, and last the accounts.
//!
//! Nothing that exists is overwritten. Without `merge` an existing domain,
//! account or alias refuses the whole import; with it, existing ones are
//! kept as they are and reported.

mod state;

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use super::keys::{Algorithm, to_pem};
use super::{Key, Plan};
use crate::cli::config_edit::ConfigDocument;
use crate::config::Config;
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::util::address::normalize;
use crate::util::path_containment::contained_child;

/// How imported accounts get a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Passwords {
	/// A random temporary password per account, written to this new file
	/// (mode 0600) as `account<TAB>password` lines.
	File(PathBuf),
	/// A random password nobody is told: the operator sets one later with
	/// `epistle account password`.
	Reset,
}

/// What [`apply`] did, or [`prepare`] would do.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Outcome {
	/// Domains added to the configuration.
	pub(crate) domains_added: Vec<String>,
	/// Domains already configured, left as they were.
	pub(crate) domains_kept: Vec<String>,
	/// Accounts created (disabled for login).
	pub(crate) accounts_added: Vec<String>,
	/// Accounts that already existed, left as they were.
	pub(crate) accounts_kept: Vec<String>,
	/// Aliases added.
	pub(crate) aliases_added: Vec<String>,
	/// Aliases that already existed, left as they were.
	pub(crate) aliases_kept: Vec<String>,
	/// Key files written (paths), one per domain and selector.
	pub(crate) key_files: Vec<String>,
	/// The `[dkim]` change, when the imported keys can sign every domain.
	pub(crate) dkim: Option<String>,
	/// Things the operator has to know.
	pub(crate) notes: Vec<String>,
	/// What was planned and not done, each with the reason. Any entry makes
	/// the import fail after the rest of it is written.
	pub(crate) failures: Vec<String>,
	/// Whether the configuration file changed (the server then needs a
	/// restart).
	#[serde(skip)]
	pub(crate) config_changed: bool,
}

/// Why an import did not happen.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ApplyError {
	/// Something exists already, or the input is unusable: exit code 2.
	#[error("{0}")]
	Refused(String),
	/// A write failed: exit code 1.
	#[error("{0}")]
	Failed(String),
}

/// Everything decided, ready to write.
pub(crate) struct Prepared {
	/// The outcome to report.
	pub(crate) outcome: Outcome,
	document: ConfigDocument,
	config: Config,
	new_accounts: Vec<super::Account>,
	key_paths: Vec<(PathBuf, usize)>,
	pending: state::Pending,
}

/// Decide what the import changes, refusing conflicts unless `merge`.
pub(crate) fn prepare(
	plan: &Plan,
	config_path: &Path,
	merge: bool,
) -> Result<Prepared, ApplyError> {
	let mut document = ConfigDocument::open(config_path).map_err(ApplyError::Failed)?;
	let config = document.config().map_err(ApplyError::Failed)?;
	let store = open_store(&config, &config.domains)?;
	let mut outcome = Outcome::default();
	let mut conflicts = Vec::new();
	// A state file that exists holds the domains and aliases a started server
	// uses, so they are added to it rather than to the configuration file.
	let domains_in_state = state::domains_in_state(&config);
	let aliases_in_state = state::aliases_in_state(&config);
	let mut pending = state::Pending::default();

	let mut domains = config.domains.clone();
	// The domains the state file holds are configured too: a planned domain
	// already in it is kept, as one in the configuration file is.
	let state_domains = if domains_in_state {
		crate::domain::state::file::DomainsFile::read(&crate::domain::state::path(&config.data_dir))
			.map_err(io_failed)?
			.map(|file| file.names())
			.unwrap_or_default()
	} else {
		Vec::new()
	};
	// Each plan entry is looked up in a set, not scanned for in the list:
	// the plan comes from a file somebody else wrote and may be long.
	let mut known: std::collections::HashSet<String> = domains
		.iter()
		.chain(state_domains.iter())
		.map(|domain| domain.to_ascii_lowercase())
		.collect();
	for domain in &plan.domains {
		if !known.insert(domain.to_ascii_lowercase()) {
			conflicts.push(format!("domain {domain} is already configured"));
			outcome.domains_kept.push(domain.clone());
		} else {
			if domains_in_state {
				pending.add_domain(domain);
			} else {
				domains.push(domain.clone());
			}
			outcome.domains_added.push(domain.clone());
		}
	}
	let views = store.account_views();
	let existing: std::collections::HashSet<String> = views.iter().map(|v| v.0.clone()).collect();
	let mut new_accounts = Vec::new();
	for account in &plan.accounts {
		if existing.contains(&account.name) {
			conflicts.push(format!("account {} already exists", account.name));
			outcome.accounts_kept.push(account.name.clone());
		} else {
			outcome.accounts_added.push(account.name.clone());
			new_accounts.push(account.clone());
		}
	}
	// A member is delivered to only when it is an account of this server:
	// one already here or one this import creates. Any other member would be
	// stored and never receive mail, so it is left out and the outcome says so.
	// Both sides are compared in the form delivery looks addresses up by.
	let local: std::collections::HashSet<String> = views
		.iter()
		.flat_map(|view| view.1.iter())
		.chain(
			new_accounts
				.iter()
				.flat_map(|account| account.addresses.iter()),
		)
		.map(|address| normalize(address))
		.collect();
	for alias in &plan.aliases {
		if config
			.alias
			.iter()
			.any(|a| a.address.eq_ignore_ascii_case(&alias.address))
		{
			conflicts.push(format!("alias {} already exists", alias.address));
			outcome.aliases_kept.push(alias.address.clone());
			continue;
		}
		let (members, left_out): (Vec<String>, Vec<String>) = alias
			.members
			.iter()
			.map(|member| normalize(member))
			.partition(|member| local.contains(member));
		for member in &left_out {
			outcome.notes.push(format!(
				"alias {}: member {member} is not an account of this server, so it was left out",
				alias.address
			));
		}
		if members.is_empty() {
			outcome.failures.push(format!(
				"alias {} was not created: none of its members is an account of this server",
				alias.address
			));
			continue;
		}
		if aliases_in_state {
			pending.add_alias(&alias.address, members, alias.hidden);
		} else {
			let members = toml_edit::Array::from_iter(members.iter().map(String::as_str));
			document
				.upsert_element(
					"alias",
					"address",
					&alias.address,
					&[
						("members", toml_edit::Value::Array(members)),
						("hidden", toml_edit::Value::from(alias.hidden)),
					],
				)
				.map_err(ApplyError::Failed)?;
		}
		outcome.aliases_added.push(alias.address.clone());
	}
	if !conflicts.is_empty() && !merge {
		return Err(ApplyError::Refused(format!(
			"refusing to overwrite what exists ({}); rerun with --merge to keep those and add the rest",
			conflicts.join("; ")
		)));
	}
	state::check(&config, &pending).map_err(ApplyError::Refused)?;
	if !domains_in_state {
		let array = toml_edit::Array::from_iter(domains.iter().map(String::as_str));
		document
			.replace_top_array("domains", array)
			.map_err(ApplyError::Failed)?;
	}

	let key_dir = contained_child(&config.data_dir, "dkim-migrated").map_err(io_failed)?;
	let mut key_paths = Vec::new();
	for (index, key) in plan.keys.iter().enumerate() {
		let path = key_path(&key_dir, key)?;
		check_key(&path, key)?;
		outcome.key_files.push(path.display().to_string());
		key_paths.push((path, index));
	}
	let added = outcome.domains_added.clone();
	choose_dkim(
		plan,
		&config,
		&added,
		&key_paths,
		&mut document,
		&mut outcome,
	)?;
	document.config().map_err(ApplyError::Failed)?;
	Ok(Prepared {
		outcome,
		document,
		config,
		new_accounts,
		key_paths,
		pending,
	})
}

/// Write what [`prepare`] decided.
pub(crate) fn apply(
	plan: &Plan,
	prepared: Prepared,
	passwords: &Passwords,
) -> Result<Outcome, ApplyError> {
	let Prepared {
		mut outcome,
		document,
		config,
		new_accounts,
		key_paths,
		pending,
	} = prepared;
	// Everything that can fail because of the arguments or the destination
	// comes first and writes nothing the operator has to clean up: the
	// passwords, the account store, and the password file, which is created
	// exclusively with mode 0600 before the configuration is touched.
	// `edited` is the configuration as the import left it, with the domains
	// the configuration file gains. The store is opened on it, so an alias the
	// import adds is held against the accounts too.
	let edited = document.config().map_err(ApplyError::Failed)?;
	let mut secrets: Vec<(String, Zeroizing<String>)> = new_accounts
		.iter()
		.map(|account| Ok((account.name.clone(), temporary_password()?)))
		.collect::<Result<_, ApplyError>>()?;
	let store = open_store(&edited, &edited.domains)?;
	let password_file = match passwords {
		Passwords::File(path) => {
			write_passwords(path, &secrets)?;
			Some(path)
		}
		Passwords::Reset => None,
	};
	let written = (|| {
		for (path, index) in &key_paths {
			write_key(path, &plan.keys[*index])?;
		}
		document.commit().map_err(ApplyError::Failed)
	})();
	let changed = match written {
		Ok(changed) => changed,
		Err(error) => {
			// The file was made for this run and no account exists yet:
			// leaving it would hand out passwords for nothing.
			if let Some(path) = password_file {
				let _ = std::fs::remove_file(path);
			}
			return Err(error);
		}
	};
	outcome.config_changed = changed == crate::cli::config_edit::Outcome::Changed;
	let store = if pending.is_empty() {
		store
	} else {
		write_state(&config, &edited, &pending, store, &mut outcome)
	};
	let policy = crate::password::Policy::from_config(&config.auth);
	for (account, (_, secret)) in new_accounts.iter().zip(secrets.iter_mut()) {
		let created = DynamicAccount::with_password(
			account.name.clone(),
			account.addresses.clone(),
			secret,
			&policy,
			config.auth.scram,
		)
		.and_then(|built| {
			store.add(DynamicAccount {
				disabled: true,
				catch_all: account.catch_all.clone(),
				display_name: account.display_name.clone(),
				..built
			})
		});
		if let Err(error) = created {
			outcome.accounts_added.retain(|name| name != &account.name);
			outcome
				.failures
				.push(format!("account {} was not created: {error}", account.name));
		}
	}
	Ok(outcome)
}

/// Write the pending domains and aliases, and return the store that knows
/// them. A failure is recorded in `outcome` and the store as it was is kept,
/// so the accounts still go through the same checks.
fn write_state(
	config: &Config,
	edited: &Config,
	pending: &state::Pending,
	store: AccountStore,
	outcome: &mut Outcome,
) -> AccountStore {
	if let Err(error) = state::commit(config, edited, pending) {
		outcome.failures.push(error);
		return store;
	}
	let hosted = edited.with_current_domains_file().domains;
	match open_store(edited, &hosted) {
		Ok(reopened) => reopened,
		Err(error) => {
			outcome.failures.push(error.to_string());
			store
		}
	}
}

fn open_store(config: &Config, domains: &[String]) -> Result<AccountStore, ApplyError> {
	AccountStore::open(
		&config.data_dir,
		domains.to_vec(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map(|store| store.with_aliases(crate::aliases::current(config)))
	.map_err(|error| ApplyError::Failed(format!("opening account store: {error}")))
}

fn io_failed(error: std::io::Error) -> ApplyError {
	ApplyError::Failed(error.to_string())
}

/// `<data_dir>/dkim-migrated/<domain>/<selector>.<algorithm>.pem`.
fn key_path(dir: &Path, key: &Key) -> Result<PathBuf, ApplyError> {
	let algorithm = match key.algorithm {
		Algorithm::Ed25519 => "ed25519",
		Algorithm::Rsa => "rsa",
	};
	let domain_dir = contained_child(dir, &key.domain).map_err(io_failed)?;
	contained_child(&domain_dir, &format!("{}.{algorithm}.pem", key.selector)).map_err(io_failed)
}

/// Refuse, before anything is written, a key file that holds another key.
fn check_key(path: &Path, key: &Key) -> Result<(), ApplyError> {
	match std::fs::read(path) {
		Ok(existing) if existing != to_pem(&key.pkcs8).as_bytes() => {
			Err(ApplyError::Refused(format!(
				"{} exists and holds another key; move it away first",
				path.display()
			)))
		}
		_ => Ok(()),
	}
}

/// Write a key file (mode 0600, directories 0700). An existing file with
/// the same key is kept; one with another key is never replaced.
fn write_key(path: &Path, key: &Key) -> Result<(), ApplyError> {
	let pem = to_pem(&key.pkcs8);
	if let Ok(existing) = std::fs::read(path) {
		return if existing == pem.as_bytes() {
			Ok(())
		} else {
			Err(ApplyError::Refused(format!(
				"{} exists and holds another key; move it away first",
				path.display()
			)))
		};
	}
	if let Some(parent) = path.parent() {
		let mut builder = std::fs::DirBuilder::new();
		builder.recursive(true);
		#[cfg(unix)]
		std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
		builder.create(parent).map_err(io_failed)?;
	}
	private_file(path)
		.and_then(|mut file| file.write_all(pem.as_bytes()))
		.map_err(|error| ApplyError::Failed(format!("{}: {error}", path.display())))
}

/// A new file only the owner can read; an existing one is refused.
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
	let mut options = std::fs::OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
	options.open(path)
}

fn write_passwords(path: &Path, secrets: &[(String, Zeroizing<String>)]) -> Result<(), ApplyError> {
	let mut body = Zeroizing::new(String::new());
	for (name, secret) in secrets {
		body.push_str(name);
		body.push('\t');
		body.push_str(secret);
		body.push('\n');
	}
	let mut file = private_file(path)
		.map_err(|error| ApplyError::Refused(format!("{}: {error}", path.display())))?;
	file.write_all(body.as_bytes()).map_err(|error| {
		// Made here a moment ago, so it is ours to remove.
		let _ = std::fs::remove_file(path);
		ApplyError::Failed(format!("{}: {error}", path.display()))
	})
}

/// 24 random octets as URL-safe base64: 32 printable ASCII characters.
fn temporary_password() -> Result<Zeroizing<String>, ApplyError> {
	use base64::Engine;
	let bytes = ring::rand::generate::<[u8; 24]>(&ring::rand::SystemRandom::new())
		.map_err(|_| ApplyError::Failed("the system random generator is unavailable".into()))?
		.expose();
	Ok(Zeroizing::new(
		base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
	))
}

/// One imported domain's keys: the first ed25519 key Mox signs it with, and
/// the first RSA key when there is one. Indexes into `plan.keys`.
#[derive(Clone, Copy)]
struct DomainKeys {
	ed: usize,
	rsa: Option<usize>,
}

/// Keep every imported domain signing with the key Mox published for it.
///
/// Without a `[dkim]` block the first imported domain's pair becomes the
/// default (the server needs one, and it also signs any domain added
/// later); with one, the operator's default is left as it is. Every other
/// imported domain whose keys differ from the default gets a
/// `[[dkim.domain]]` override, so one domain or several sharing one pair
/// end up exactly as before per-domain keys existed. A domain Mox signs
/// without an ed25519 key cannot have an override and signs with the
/// default, which a note says. Domains kept by `--merge` keep their
/// settings.
fn choose_dkim(
	plan: &Plan,
	config: &Config,
	added: &[String],
	key_paths: &[(PathBuf, usize)],
	document: &mut ConfigDocument,
	outcome: &mut Outcome,
) -> Result<(), ApplyError> {
	let path = |index: usize| -> Result<String, ApplyError> {
		key_paths
			.iter()
			.find(|(_, i)| *i == index)
			.map(|(path, _)| path.display().to_string())
			.ok_or_else(|| ApplyError::Failed("an imported DKIM key has no file".into()))
	};
	let mut without_ed25519 = Vec::new();
	let mut imported: Vec<(&String, DomainKeys)> = Vec::new();
	for domain in added {
		let of = |algorithm: Algorithm| {
			plan.keys.iter().position(|key| {
				key.algorithm == algorithm && key.domain.eq_ignore_ascii_case(domain)
			})
		};
		match of(Algorithm::Ed25519) {
			Some(ed) => imported.push((
				domain,
				DomainKeys {
					ed,
					rsa: of(Algorithm::Rsa),
				},
			)),
			None if plan
				.keys
				.iter()
				.any(|key| key.domain.eq_ignore_ascii_case(domain)) =>
			{
				without_ed25519.push(domain.clone());
			}
			None => {}
		}
	}
	let same_key = |a: usize, b: usize| {
		plan.keys[a].selector == plan.keys[b].selector && *plan.keys[a].pkcs8 == *plan.keys[b].pkcs8
	};
	let same = |a: DomainKeys, b: DomainKeys| {
		same_key(a.ed, b.ed)
			&& match (a.rsa, b.rsa) {
				(Some(a), Some(b)) => same_key(a, b),
				(None, None) => true,
				_ => false,
			}
	};
	let mut summary = Vec::new();
	let default = match (&config.dkim, imported.first()) {
		(None, Some((_, keys))) => {
			let ed_selector = plan.keys[keys.ed].selector.clone();
			let mut text = format!("signing with the imported ed25519 selector {ed_selector}");
			let mut fields: Vec<crate::cli::config_edit::FieldChange> = vec![
				("selector", Some(ed_selector.into())),
				("key_file", Some(path(keys.ed)?.into())),
			];
			match keys.rsa {
				Some(rsa) => {
					let selector = plan.keys[rsa].selector.clone();
					text.push_str(&format!(" and rsa selector {selector}"));
					fields.push(("rsa_selector", Some(selector.into())));
					fields.push(("rsa_key_file", Some(path(rsa)?.into())));
				}
				None => {
					fields.push(("rsa_selector", None));
					fields.push(("rsa_key_file", None));
				}
			}
			document
				.set_table_fields(&["dkim"], &fields)
				.map_err(ApplyError::Failed)?;
			summary.push(text);
			Some(*keys)
		}
		_ => None,
	};
	let mut overridden = Vec::new();
	for (domain, keys) in &imported {
		if default.is_some_and(|default| same(default, *keys)) {
			continue;
		}
		let mut fields: Vec<(&str, toml_edit::Value)> = vec![
			("selector", plan.keys[keys.ed].selector.clone().into()),
			("key_file", path(keys.ed)?.into()),
		];
		if let Some(rsa) = keys.rsa {
			fields.push(("rsa_selector", plan.keys[rsa].selector.clone().into()));
			fields.push(("rsa_key_file", path(rsa)?.into()));
		}
		document
			.upsert_nested_element(&["dkim"], "domain", "name", domain, &fields)
			.map_err(ApplyError::Failed)?;
		overridden.push(domain.as_str());
	}
	if !overridden.is_empty() {
		summary.push(format!("per-domain keys for {}", overridden.join(", ")));
	}
	if !without_ed25519.is_empty() {
		outcome.notes.push(format!(
			"{} had no ed25519 DKIM key, so the [dkim] default signs it; publish that \
			 selector (epistle dns-records) before moving its mail",
			without_ed25519.join(", ")
		));
	}
	if !summary.is_empty() {
		outcome.dkim = Some(summary.join("; "));
	}
	Ok(())
}

#[cfg(test)]
mod tests;
