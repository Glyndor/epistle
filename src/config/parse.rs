use std::path::Path;

use super::env::expand_env;
use super::*;

impl Config {
	/// Raise a value below the least an RFC lets a server hold to that
	/// least, and say so. A file written before the floor existed then
	/// still starts the server; `epistle limits set` refuses the value.
	fn raise_to_floors(&mut self) -> Vec<String> {
		use crate::smtp::session::{MIN_MESSAGE_SIZE, MIN_MESSAGE_SIZE_REASON};
		let mut adjusted = Vec::new();
		if let Some(size) = self.max_message_size
			&& size != 0
			&& size < MIN_MESSAGE_SIZE as u64
		{
			adjusted.push(format!(
				"max_message_size is {size} bytes in the file, below the {MIN_MESSAGE_SIZE} \
				 the server needs ({MIN_MESSAGE_SIZE_REASON}); {MIN_MESSAGE_SIZE} bytes are \
				 used. Write it with `epistle limits set max-message-size 64k`"
			));
			self.max_message_size = Some(MIN_MESSAGE_SIZE as u64);
		}
		adjusted
	}

	/// Parse the text and apply what loading changes, without validating:
	/// the step `parse_text` and `parse_text_lenient` share.
	fn parse_unvalidated(raw: &str, path: &Path) -> Result<(Self, Option<String>), ConfigError> {
		Self::parse_unvalidated_with(raw, path, true)
	}

	/// [`Self::parse_unvalidated`], laying the domain state file over the
	/// configuration file only when `overlay` is set. The second result names
	/// the sealed settings that could not be opened.
	fn parse_unvalidated_with(
		raw: &str,
		path: &Path,
		overlay: bool,
	) -> Result<(Self, Option<String>), ConfigError> {
		let (expanded, substituted) = expand_env(raw)?;
		let config: Config = toml::from_str(&expanded).map_err(|source| ConfigError::Parse {
			path: path.to_path_buf(),
			source: Box::new(redacted(&source, &expanded, &substituted)),
		})?;
		let (mut config, unopened) = super::sealed::open_loaded(config, raw, &expanded, path)?;
		config.mixed_case = config.normalize_identifiers();
		config.adjusted = config.raise_to_floors();
		let ignored = config.ignore_legacy_values();
		config.adjusted.extend(ignored);
		if overlay {
			config
				.overlay_domains_file()
				.map_err(ConfigError::Invalid)?;
			config
				.overlay_aliases_file()
				.map_err(ConfigError::Invalid)?;
		} else {
			config.domain_seed = crate::domain::state::DomainSeed::capture(&config);
			config.alias_seed = Some(config.alias.clone());
		}
		Ok((config, unopened))
	}

	/// Load and validate the configuration file alone, without the domain
	/// state file of its data directory: what `epistle domain import` reads,
	/// so it can replace a state file that does not parse.
	pub(crate) fn load_ignoring_domains_file(path: &Path) -> Result<Self, ConfigError> {
		super::permissions::check_permissions(path, "config file")?;
		let raw = super::read::text(path)?;
		let (config, unopened) = Self::parse_unvalidated_with(&raw, path, false)?;
		if let Some(why) = unopened {
			return Err(ConfigError::Invalid(why));
		}
		config.validate()?;
		Ok(config)
	}

	/// Parse and validate text already read from a verified config descriptor.
	pub(crate) fn parse_text(raw: &str, path: &Path) -> Result<Self, ConfigError> {
		let (config, unopened) = Self::parse_unvalidated(raw, path)?;
		if let Some(why) = unopened {
			return Err(ConfigError::Invalid(why));
		}
		config.validate()?;
		config.install_process_settings();
		Ok(config)
	}

	/// Parse text for a command that has to work on a file the validation
	/// refuses: it still has to be well-formed TOML with known keys, but a
	/// validation failure is kept in [`Config::validation_error`] instead of
	/// stopping the load.
	pub(crate) fn parse_text_lenient(raw: &str, path: &Path) -> Result<Self, ConfigError> {
		let (mut config, unopened) = Self::parse_unvalidated(raw, path)?;
		config.validation_error =
			unopened.or_else(|| config.validate().err().map(|error| error.to_string()));
		if config.validation_error.is_none() {
			config.install_process_settings();
		}
		Ok(config)
	}
}

/// The shortest substituted value that is also replaced where it is not
/// quoted in the message.
const MIN_BARE_VALUE_BYTES: usize = 8;

/// The parse error without the text it cannot be shown with: its line and
/// column, its message and the key it is about, with every substituted value
/// replaced by the reference that produced it. The source line is left out, since it holds
/// the values. The message can show a value escaped, as `Debug` writes a
/// string, so each value is replaced in that form too. The line and the
/// column are counted in the substituted text, and the message says so.
fn redacted(
	source: &toml::de::Error,
	text: &str,
	substituted: &[(String, String)],
) -> toml::de::Error {
	let mut forms: Vec<(String, String)> = Vec::new();
	for (name, value) in substituted.iter().filter(|(_, value)| !value.is_empty()) {
		let reference = format!("${{{name}}}");
		let debug = format!("{value:?}");
		// The value as the message quotes it is always replaced, in double quotes
		// and in the backticks of an unknown variant or field name. The bare value
		// is replaced only when it is long enough not to match inside other
		// words, such as the `u` of `u64`.
		forms.push((debug.clone(), format!("\"{reference}\"")));
		forms.push((format!("`{value}`"), format!("`{reference}`")));
		if value.len() >= MIN_BARE_VALUE_BYTES {
			if let Some(escaped) = debug
				.strip_prefix('"')
				.and_then(|rest| rest.strip_suffix('"'))
			{
				forms.push((escaped.to_string(), reference.clone()));
			}
			forms.push((value.clone(), reference));
		}
	}
	// The longest form first, so that a form inside a longer one is replaced whole.
	forms.sort_by_key(|(form, _)| std::cmp::Reverse(form.len()));
	// Without the input the error shows its message and the key it is about.
	let mut bare = source.clone();
	bare.set_input(None);
	let mut message =
		crate::storage::unparsable::without_values(bare.to_string().trim_end()).to_string();
	for (form, reference) in &forms {
		message = message.replace(form.as_str(), reference);
	}
	let message = match source.span() {
		Some(span) => {
			let (line, column) = line_and_column(text, span.start);
			let counted = if substituted.is_empty() {
				""
			} else {
				" in the text with the ${VAR} values substituted"
			};
			format!("line {line}, column {column}{counted}: {message}")
		}
		None => message,
	};
	<toml::de::Error as serde::de::Error>::custom(message)
}

/// The line and the column, both counted from 1, of a byte offset in `text`.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
	let head = &text.as_bytes()[..offset.min(text.len())];
	let start = head
		.iter()
		.rposition(|byte| *byte == b'\n')
		.map_or(0, |at| at + 1);
	let line = 1 + head.iter().filter(|byte| **byte == b'\n').count();
	let column = 1 + String::from_utf8_lossy(&head[start..]).chars().count();
	(line, column)
}
