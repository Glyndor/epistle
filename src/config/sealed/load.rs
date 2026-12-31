//! What loading the configuration does with sealed values: open them, and
//! note which secrets are sealed and which are not.

use std::path::Path;

use toml_edit::DocumentMut;

use super::{Report, SlotKind, carries_secret, install, is_sealed, open, read_bounded, replace};
use crate::config::{Config, ConfigError};
use crate::storage::MessageCrypto;

/// The database server reads the password file too, so it stays readable.
pub(super) const DATABASE_PASSWORD_FILE: &str = "database.password_file";

/// Open every sealed value of `config`, parsed from `expanded`; `raw` is the
/// text before the `${VAR}` references were substituted.
///
/// The second result names the sealed settings that do not open. Those values
/// are left empty in the returned configuration, so that a caller which keeps
/// going cannot use the sealed text as a secret.
pub(in crate::config) fn open_loaded(
	mut config: Config,
	raw: &str,
	expanded: &str,
	path: &Path,
) -> Result<(Config, Option<String>), ConfigError> {
	// A key that does not load is reported where the storage needs it; here
	// it means that nothing sealed opens, and the reason goes with that.
	let (crypto, unloadable) = match MessageCrypto::from_parts(config.storage.as_ref(), &[]) {
		Ok(crypto) => (Some(crypto), None),
		Err(error) => (None, Some(error)),
	};
	if let Some(crypto) = &crypto {
		install(crypto);
	}
	let keyed = crypto
		.as_ref()
		.is_some_and(|crypto| !crypto.key_listing().is_empty());
	// Without the document nothing sealed can be opened, so the configuration
	// is not handed on as it is. The parser's error can quote the text, so it
	// is not repeated.
	let mut document = expanded.parse::<DocumentMut>().map_err(|_| {
		ConfigError::Invalid(format!(
			"{}: cannot read the configuration, so its sealed values cannot be opened",
			path.display()
		))
	})?;
	let mut report = Report::default();
	let mut failed: Vec<String> = Vec::new();
	// Only a secret setting is opened: any other text that begins with the
	// prefix stays as it is, for the validation of its own setting to judge.
	super::visit(&mut document, &mut |slot, value| {
		let sealed_value = value
			.as_str()
			.filter(|text| slot.kind == SlotKind::Value && is_sealed(text));
		let Some(text) = sealed_value else {
			return;
		};
		let opened = crypto.as_ref().and_then(|crypto| open(crypto, text));
		report.sealed.push(slot.name.to_string());
		let plain = match opened {
			Some((plain, _)) => plain,
			None => {
				failed.push(slot.name.to_string());
				String::new()
			}
		};
		replace(value, plain);
	});
	if !report.sealed.is_empty() {
		// The error of this parse could quote an opened value, so it is not
		// repeated.
		config = toml::from_str(&document.to_string()).map_err(|_| {
			ConfigError::Invalid(format!(
				"{}: cannot read the configuration with the sealed value of {} opened",
				path.display(),
				report.sealed.join(", ")
			))
		})?;
	}
	super::visit(&mut document, &mut |slot, value| {
		let Some(file) = value.as_str().filter(|_| slot.kind == SlotKind::File) else {
			return;
		};
		// A file that cannot be read is for its reader to report.
		let Ok(content) = read_bounded(Path::new(file)) else {
			return;
		};
		if !is_sealed(content.trim()) {
			return;
		}
		let name = format!("{} (file contents)", slot.name);
		if crypto
			.as_ref()
			.and_then(|crypto| open(crypto, content.trim()))
			.is_none()
		{
			failed.push(name.clone());
		}
		report.sealed.push(name);
	});
	if keyed {
		report.plain = plain_settings(raw);
	}
	config.sealing = report;
	let failed = (!failed.is_empty()).then(|| {
		let unopened = failed
			.iter()
			.map(|name| super::unopened(name))
			.collect::<Vec<_>>()
			.join("; ");
		match unloadable {
			// The error names a file or a variable, never key material.
			Some(error) => format!("{unopened}; the storage keys do not load: {error}"),
			None => unopened,
		}
	});
	Ok((config, failed))
}

/// The settings of the file that hold a readable secret. A `${VAR}`
/// reference keeps the secret out of the file and is not one.
fn plain_settings(raw: &str) -> Vec<String> {
	let Ok(mut document) = raw.parse::<DocumentMut>() else {
		return Vec::new();
	};
	let mut plain = Vec::new();
	super::visit(&mut document, &mut |slot, value| {
		let Some(text) = value.as_str().filter(|text| !text.contains("${")) else {
			return;
		};
		match slot.kind {
			SlotKind::Value => {
				if !is_sealed(text) && carries_secret(slot.name, text) {
					plain.push(slot.name.to_string());
				}
			}
			SlotKind::File => {
				let readable = slot.name != DATABASE_PASSWORD_FILE
					&& read_bounded(Path::new(text)).is_ok_and(|content| {
						!content.trim().is_empty() && !is_sealed(content.trim())
					});
				if readable {
					plain.push(format!("{} (file contents)", slot.name));
				}
			}
		}
	});
	plain
}
