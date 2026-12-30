//! The DNS credentials the generated compose file hands to the `mail` service.

use std::path::{Path, PathBuf};

use super::Answers;

/// The token variable and token file of every DNS entry the container reads.
///
/// `init` writes one `[dns]`. When the configuration on disk already holds a
/// list of `[[dns]]` tables (one credential per zone, which `init` leaves
/// alone), the container needs the credential of each of them, so they come
/// from that file and not from the single entry of the answers.
///
/// Besides the token, a provider can read a credential from a file of its own
/// (`credentials_file`, the service-account key of Google Cloud). The
/// container sees only what the compose file mounts, so every such file the
/// configuration names is returned as one more file to mount, next to the
/// token files.
pub(super) fn of(answers: &Answers) -> Vec<(Option<String>, Option<PathBuf>)> {
	let mut found = match kept_dns_list(&answers.config_path) {
		Some(kept) => kept,
		None => answers
			.dns
			.iter()
			.map(|dns| (dns.token_env.clone(), dns.token_file.clone()))
			.collect(),
	};
	for file in credential_files(&answers.config_path) {
		if !found.iter().any(|(_, known)| known.as_ref() == Some(&file)) {
			found.push((None, Some(file)));
		}
	}
	found
}

/// The files the `[dns]` table, or every `[[dns]]` table, of the
/// configuration at `path` reads a provider credential from:
/// `credentials_file`. The token files come from the answers or from
/// [`kept_dns_list`], which is the single source of the token: reading them
/// here too would keep mounting a token the answers replaced. Empty when the
/// file is absent or has no such key.
fn credential_files(path: &Path) -> Vec<PathBuf> {
	let Some(text) = crate::cli::regular::read::read_to_string(path).ok() else {
		return Vec::new();
	};
	let Ok(value) = toml::from_str::<toml::Value>(&text) else {
		return Vec::new();
	};
	let mut files = Vec::new();
	for entry in dns_entries(&value) {
		if let Some(file) = entry.get("credentials_file").and_then(toml::Value::as_str) {
			let file = PathBuf::from(file);
			if !files.contains(&file) {
				files.push(file);
			}
		}
	}
	files
}

/// The variables the `[dns]` table, or every `[[dns]]` table, of the
/// configuration at `path` reads a secret access key or a consumer key from.
/// The container that writes the zone needs them as much as the token
/// variable, so they are forwarded the same way. Empty when the file is absent.
/// A file that is there but cannot be read or parsed is an error: an empty
/// list would drop the variables from the container without a word.
pub(in crate::cli::init) fn key_envs(path: &Path) -> std::io::Result<Vec<String>> {
	let text = match crate::cli::regular::read::read_to_string(path) {
		Ok(text) => text,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	let value: toml::Value = toml::from_str(&text).map_err(|error| {
		let file = path.display().to_string();
		std::io::Error::new(
			std::io::ErrorKind::InvalidData,
			crate::storage::unparsable::unparsable(
				&file,
				crate::storage::unparsable::toml_place(&text, &error),
			),
		)
	})?;
	let mut names: Vec<String> = Vec::new();
	for entry in dns_entries(&value) {
		for key in ["secret_key_env", "consumer_key_env"] {
			let Some(name) = entry.get(key).and_then(toml::Value::as_str) else {
				continue;
			};
			if name.is_empty() {
				return Err(std::io::Error::new(
					std::io::ErrorKind::InvalidData,
					format!(
						"{} has a [dns] entry with an empty {key}: name the variable, or remove the key",
						path.display()
					),
				));
			}
			if !names.iter().any(|known| known == name) {
				names.push(name.to_string());
			}
		}
	}
	Ok(names)
}

/// The `[dns]` table, or each element of the `[[dns]]` list, of a parsed
/// configuration. Empty when there is none.
fn dns_entries(value: &toml::Value) -> Vec<&toml::Value> {
	match value.get("dns") {
		Some(list) if list.is_array() => list.as_array().into_iter().flatten().collect(),
		Some(table) => vec![table],
		None => Vec::new(),
	}
}

/// The credentials of the `[[dns]]` list in the configuration at `path`, or
/// `None` when the file is absent or its `dns` is not a list.
fn kept_dns_list(path: &Path) -> Option<Vec<(Option<String>, Option<PathBuf>)>> {
	let text = crate::cli::regular::read::read_to_string(path).ok()?;
	let value: toml::Value = toml::from_str(&text).ok()?;
	let list = value.get("dns")?.as_array()?;
	Some(
		list.iter()
			.map(|entry| {
				let text = |key: &str| entry.get(key).and_then(toml::Value::as_str);
				(
					text("token_env").map(str::to_string),
					text("token_file").map(PathBuf::from),
				)
			})
			.collect(),
	)
}

/// The token the configuration at `path` names for a single `[dns]` table:
/// its `token_env` and `token_file`. `None` when the file is absent, has no
/// `[dns]` table, or has the `[[dns]]` list, whose tokens
/// [`kept_dns_list`] reads. `stack update` takes the token from here, so a
/// token edited in the configuration replaces the one the compose file
/// carried instead of joining it.
pub(in crate::cli::init) fn single_table(path: &Path) -> Option<super::super::answers::DnsAnswers> {
	let text = crate::cli::regular::read::read_to_string(path).ok()?;
	let value: toml::Value = toml::from_str(&text).ok()?;
	let table = value.get("dns")?.as_table()?;
	let text = |key: &str| table.get(key).and_then(toml::Value::as_str);
	let token_env = text("token_env").map(str::to_string);
	let token_file = text("token_file").map(PathBuf::from);
	(token_env.is_some() || token_file.is_some()).then(|| super::super::answers::DnsAnswers {
		token_env,
		token_file,
		..Default::default()
	})
}
