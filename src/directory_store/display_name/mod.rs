//! A person's display name: free text, kept as written.
//!
//! Unlike an address it is never lowercased or otherwise rewritten: any
//! case and any script is fine. It ends up in a `From` header and in JMAP
//! `Identity.name`, so it is trimmed, bounded, and refused when it carries a
//! control character (CR and LF included), which is what would let it break
//! out of a header line.

/// The longest display name accepted, in characters.
pub const MAX_CHARS: usize = 128;

/// The stored form of a display name: trimmed, `None` when empty, or why it
/// is refused.
pub fn validate(raw: &str) -> Result<Option<String>, String> {
	let trimmed = raw.trim();
	if trimmed.is_empty() {
		return Ok(None);
	}
	if trimmed.chars().any(char::is_control) {
		return Err("the display name must not contain control characters or line breaks".into());
	}
	let chars = trimmed.chars().count();
	if chars > MAX_CHARS {
		return Err(format!(
			"the display name is {chars} characters; the maximum is {MAX_CHARS}"
		));
	}
	Ok(Some(trimmed.to_string()))
}

/// [`validate`] for a name an account is given. It also refuses the
/// characters that reorder the text around them, which let a name read as
/// another one. Not asked of recipients, whose names are somebody else's, nor
/// of a configuration that already loads.
pub fn validate_new(raw: &str) -> Result<Option<String>, String> {
	let shown = validate(raw)?;
	let reorders = shown.as_deref().is_some_and(|shown| {
		shown.chars().any(|c| {
			crate::util::validation::is_bidi_or_invisible(c) || matches!(c, '\u{2028}' | '\u{2029}')
		})
	});
	if reorders {
		return Err(
			"the display name must not contain bidirectional formatting or line separator characters"
				.into(),
		);
	}
	Ok(shown)
}

/// `raw` when mail may carry it on the account's behalf. A name read from a
/// file was not necessarily checked on the way in.
pub fn publishable(raw: &str) -> Option<String> {
	validate_new(raw).ok().flatten()
}

/// [`validate`] for a store write, as a [`super::StoreError`].
pub(super) fn stored(raw: Option<&str>) -> Result<Option<String>, super::StoreError> {
	match raw {
		Some(raw) => validate_new(raw).map_err(super::StoreError::Invalid),
		None => Ok(None),
	}
}

impl super::AccountStore {
	/// Set (or, with an empty `raw`, clear) a dynamic account's display
	/// name and return what was stored. `NotFound` for static and unknown
	/// accounts; `Invalid` for a name [`validate`] refuses.
	pub fn set_display_name(
		&self,
		name: &str,
		raw: &str,
	) -> Result<Option<String>, super::StoreError> {
		self.set_display_name_if(name, raw, |_| true)
	}

	/// [`set_display_name`](Self::set_display_name) for a caller whose reach
	/// over the account was decided before the request reached the store:
	/// `authorize` is asked about the account as it is under the store's lock,
	/// just before the name changes, and a refusal answers like an account that
	/// does not exist, with the name left as it was.
	pub fn set_display_name_if(
		&self,
		name: &str,
		raw: &str,
		authorize: impl FnOnce(&super::DynamicAccount) -> bool,
	) -> Result<Option<String>, super::StoreError> {
		let display_name = validate_new(raw).map_err(super::StoreError::Invalid)?;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| super::StoreError::NotFound(name.to_string()))?;
			if !authorize(target) {
				return Err(super::StoreError::NotFound(name.to_string()));
			}
			target.display_name = display_name.clone();
			Ok(())
		})?;
		Ok(display_name)
	}

	/// The display name of a static or dynamic account.
	pub fn display_name(&self, name: &str) -> Option<String> {
		if let Some(account) = self.dynamic(name) {
			return account.display_name;
		}
		self.static_accounts
			.iter()
			.find(|account| account.name == name)
			.and_then(|account| account.display_name.clone())
	}
}

#[cfg(test)]
mod tests;
