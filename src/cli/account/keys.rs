//! `epistle account keys`: the OpenPGP and S/MIME public keys of an account,
//! through the account store methods.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand as ClapSubcommand};
use serde_json::{Value, json};

use super::{init_log_id, prepare_show};
use crate::cli::{exit, style};
use crate::directory_store::AccountStore;
use crate::directory_store::public_keys::{KeyError, MAX_INPUT_BYTES, PublicKey};

/// Sub-action on `epistle account keys`.
#[derive(Debug, Args)]
pub struct KeysArgs {
	/// The add|list|remove verb on the account's public keys.
	#[command(subcommand)]
	pub action: KeysSubcommand,
}

/// What to do with the public keys of one account.
#[derive(Debug, ClapSubcommand)]
pub enum KeysSubcommand {
	/// Add an OpenPGP or S/MIME public key from a file.
	Add {
		/// The account login name.
		#[arg(value_name = "NAME", value_parser = crate::cli::account::name::parse)]
		name: String,
		/// An OpenPGP certificate (armored or binary) or an S/MIME
		/// certificate (PEM or DER). A private key is refused.
		#[arg(value_name = "FILE")]
		file: PathBuf,
	},
	/// Print the public keys the account has.
	List {
		/// The account login name.
		#[arg(value_name = "NAME", value_parser = crate::cli::account::name::parse)]
		name: String,
		/// Print a JSON array of `{"kind", "fingerprint", "addresses"}`.
		#[arg(long)]
		json: bool,
	},
	/// Remove a public key by its fingerprint.
	Remove {
		/// The account login name.
		#[arg(value_name = "NAME", value_parser = crate::cli::account::name::parse)]
		name: String,
		/// The fingerprint `list` prints.
		#[arg(value_name = "FINGERPRINT")]
		fingerprint: String,
	},
}

pub(super) fn run(
	args: KeysArgs,
	config_path: &Path,
	json: bool,
	out: &mut impl Write,
) -> ExitCode {
	let name = match &args.action {
		KeysSubcommand::Add { name, .. }
		| KeysSubcommand::List { name, .. }
		| KeysSubcommand::Remove { name, .. } => name.clone(),
	};
	let store = match prepare_show(config_path, &name) {
		Ok(store) => store,
		Err(code) => return code,
	};
	if !matches!(args.action, KeysSubcommand::List { .. })
		&& let Err(code) = init_log_id(config_path)
	{
		return code;
	}
	match args.action {
		KeysSubcommand::Add { file, .. } => add(&store, &name, &file, json, out),
		KeysSubcommand::List { json: leaf, .. } => list(&store, &name, leaf || json, out),
		KeysSubcommand::Remove { fingerprint, .. } => {
			let id = store.account_id(&name);
			match store.remove_public_key(&name, &fingerprint) {
				Ok(key) => {
					crate::api::audit::log_privilege_change_by_command(
						crate::api::audit::AuditEvent::PublicKeyRemoved,
						&name,
						id,
					);
					report(out, json, "remove", &name, &key)
				}
				Err(error) => failed(&name, &error),
			}
		}
	}
}

fn failed(name: &str, error: &KeyError) -> ExitCode {
	let message = format!("account {name}: {error}");
	match error {
		KeyError::Full => exit::policy(message),
		KeyError::Store(store) => {
			style::error(message);
			exit::for_store_error(store)
		}
		KeyError::Io(_) => {
			style::error(message);
			ExitCode::FAILURE
		}
		_ => exit::refused(message),
	}
}

fn add(
	store: &AccountStore,
	name: &str,
	file: &Path,
	json: bool,
	out: &mut impl Write,
) -> ExitCode {
	// One byte past the cap is enough for the store to refuse the rest.
	let mut input = Vec::new();
	let read = std::fs::File::open(file).and_then(|file| {
		file.take(MAX_INPUT_BYTES as u64 + 1)
			.read_to_end(&mut input)
	});
	if let Err(error) = read {
		style::error(format_args!(
			"account {name}: cannot read {}: {error}",
			file.display()
		));
		return exit::for_io_error(&error);
	}
	let id = store.account_id(name);
	match store.add_public_key(name, &input) {
		Ok(key) => {
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::PublicKeyAdded,
				name,
				id,
			);
			report(out, json, "add", name, &key)
		}
		Err(error) => failed(name, &error),
	}
}

fn report(out: &mut impl Write, json: bool, action: &str, name: &str, key: &PublicKey) -> ExitCode {
	let mut report = crate::cli::json_out::Report::new(out, json);
	report.line(format_args!(
		"{action} {} key {}",
		key.kind.name(),
		key.fingerprint
	));
	report.change(
		action,
		true,
		json!({ "account": name, "kind": key.kind.name(), "fingerprint": key.fingerprint }),
		None,
	)
}

fn list(store: &AccountStore, name: &str, json: bool, out: &mut impl Write) -> ExitCode {
	let keys = match store.public_keys(name) {
		Ok(keys) => keys,
		Err(error) => return failed(name, &error),
	};
	if json {
		let rows: Vec<Value> = keys
			.iter()
			.map(|key| {
				json!({
					"kind": key.kind.name(),
					"fingerprint": key.fingerprint,
					"addresses": key.addresses,
				})
			})
			.collect();
		return crate::cli::json_out::print(out, &Value::Array(rows));
	}
	for key in keys {
		if writeln!(
			out,
			"{} {} {}",
			key.kind.name(),
			key.fingerprint,
			key.addresses.join(",")
		)
		.is_err()
		{
			return ExitCode::FAILURE;
		}
	}
	ExitCode::SUCCESS
}
