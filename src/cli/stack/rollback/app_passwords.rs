//! Warn before a rollback to a release that does not read the protocols an app
//! password is limited to. It ignores the field and opens every protocol the
//! account may use.

use std::path::Path;

use crate::directory_store::AppPasswordStore;

/// The first release that reads the protocols of an app password.
const SINCE: [u64; 3] = [0, 20, 0];

/// The most credentials named in the warning.
const NAMED: usize = 10;

/// What to tell the operator before rolling back to `version`: the app
/// passwords under `data_dir` that release would open wider. `None` when it
/// reads the restriction, or none is restricted. A version this cannot read is
/// treated as older.
pub(super) fn restriction_warning(version: &str, data_dir: &Path) -> Option<String> {
	if super::numbers(version).is_some_and(|numbers| numbers.as_slice() >= SINCE.as_slice()) {
		return None;
	}
	let store = match AppPasswordStore::open(data_dir) {
		Ok(store) => store,
		Err(error) => {
			return Some(format!(
				"cannot read the app passwords to see whether one is limited to some protocols \
				 ({error}); {version} would not apply such a limit"
			));
		}
	};
	let mut limited: Vec<String> = store
		.entries()
		.filter(|(_, app)| app.protocols.is_some())
		.map(|(account, app)| {
			format!(
				"\"{}\" of {}",
				crate::cli::term::sanitize(&app.label),
				crate::cli::term::sanitize(&account)
			)
		})
		.collect();
	if limited.is_empty() {
		return None;
	}
	limited.sort();
	let more = limited.len().saturating_sub(NAMED);
	limited.truncate(NAMED);
	let rest = if more > 0 {
		format!(" and {more} more")
	} else {
		String::new()
	};
	Some(format!(
		"{version} does not read the protocols an app password is limited to: {}{rest} would open \
		 every protocol its account may use. Revoke them first if that is not acceptable",
		limited.join(", ")
	))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::config::Protocol;
	use crate::directory_store::AppPassword;

	#[test]
	fn an_older_release_is_warned_about_a_restricted_credential_only() {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut store = AppPasswordStore::open(dir.path()).expect("open");
		for (label, protocols) in [
			("open", None),
			("printer", Some(vec![Protocol::Submission])),
		] {
			store
				.add(
					"alice",
					AppPassword {
						label: label.to_string(),
						hash: "$argon2id$placeholder".to_string(),
						number: 0,
						rotated_from: 0,
						expires_at: None,
						ip_cidr: None,
						save_sent: None,
						account_id: None,
						protocols,
						created_at: None,
					},
				)
				.expect("add");
		}
		let warning = restriction_warning("0.19.0", dir.path()).expect("warned");
		assert!(warning.contains("\"printer\" of alice"), "{warning}");
		assert!(!warning.contains("\"open\""), "{warning}");
		assert_eq!(restriction_warning("0.20.0", dir.path()), None);
	}
}
