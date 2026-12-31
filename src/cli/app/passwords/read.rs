//! The entry a change is bound to: read before anything is done, and matched
//! again by the store when it writes.

use std::process::ExitCode;

use crate::directory_store::{AppPassword, AppPasswordStore, StoreError};

/// The app password `label` of `account` as `store` holds it.
pub(super) fn entry(
	store: &AppPasswordStore,
	account: &str,
	label: &str,
) -> Result<AppPassword, ExitCode> {
	store
		.for_account(account)
		.iter()
		.find(|app| app.label == label)
		.cloned()
		.ok_or_else(|| {
			crate::cli::exit::refused(StoreError::NotFound(format!(
				"{}/{label}",
				account.to_ascii_lowercase()
			)))
		})
}

/// The entry `asked` was read as, read again after a question. Refused when
/// its label now holds another app password; a rewrite of the hash after a
/// sign-in is the same one.
pub(super) fn still(
	store: &AppPasswordStore,
	account: &str,
	asked: &AppPassword,
) -> Result<AppPassword, ExitCode> {
	let now = entry(store, account, &asked.label)?;
	if same_credential(asked, &now) {
		return Ok(now);
	}
	Err(crate::cli::exit::refused(format!(
		"the app password \"{}\" changed meanwhile; nothing was done, run it again",
		asked.label
	)))
}

/// Whether two readings of a label are of one app password.
pub(super) fn same_credential(before: &AppPassword, after: &AppPassword) -> bool {
	before.account_id == after.account_id && before.current_number() == after.current_number()
}

#[cfg(test)]
mod tests {
	use super::*;

	fn app(hash: &str) -> AppPassword {
		AppPassword {
			label: "phone".to_string(),
			hash: hash.to_string(),
			number: 0,
			rotated_from: 0,
			expires_at: None,
			ip_cidr: None,
			save_sent: None,
			account_id: None,
			protocols: None,
			created_at: Some(1_000),
		}
	}

	#[test]
	fn an_approval_outlives_a_rehash_and_not_a_replacement() {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut store = AppPasswordStore::open(dir.path()).expect("open");
		store
			.add("alice", app("$argon2id$placeholder"))
			.expect("add");
		let asked = entry(&store, "alice", "phone").expect("entry");

		// A sign-in rewrites the hash while the question is open.
		store
			.rehash_and_commit(
				"alice",
				"phone",
				&asked.hash,
				"$argon2id$rehashed".to_string(),
				|_| {},
			)
			.expect("rehash");
		let now = still(&store, "alice", &asked).expect("the same app password");
		assert_eq!(now.hash, "$argon2id$rehashed");

		store.remove("alice", "phone").expect("remove");
		store.add("alice", app("$argon2id$another")).expect("add");
		assert!(still(&store, "alice", &asked).is_err());
	}

	/// The code of a refusal, comparable.
	fn refusal(code: ExitCode) -> String {
		format!("{code:?}")
	}

	fn holding(app: AppPassword) -> (tempfile::TempDir, AppPasswordStore, AppPassword) {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut store = AppPasswordStore::open(dir.path()).expect("open");
		store.add("alice", app).expect("add");
		let asked = entry(&store, "alice", "phone").expect("entry");
		(dir, store, asked)
	}

	#[test]
	fn a_label_the_account_does_not_hold_is_refused() {
		let (_dir, store, _) = holding(app("$argon2id$placeholder"));
		let code = entry(&store, "alice", "tablet").expect_err("no such label");
		assert_eq!(refusal(code), refusal(ExitCode::from(2)));
	}

	#[test]
	fn an_app_password_removed_or_renamed_meanwhile_is_refused() {
		let (_dir, mut store, asked) = holding(app("$argon2id$placeholder"));
		store.rename("alice", "phone", "mobile").expect("rename");
		let code = still(&store, "alice", &asked).expect_err("renamed");
		assert_eq!(refusal(code), refusal(ExitCode::from(2)));
		store.remove("alice", "mobile").expect("remove");
		assert!(still(&store, "alice", &asked).is_err());
	}

	#[test]
	fn an_app_password_that_changed_holder_meanwhile_is_refused() {
		let held_by = || AppPassword {
			account_id: Some(crate::directory_store::AccountId::new()),
			..app("$argon2id$placeholder")
		};
		let (_dir, mut store, asked) = holding(held_by());
		store.remove("alice", "phone").expect("remove");
		store.add("alice", held_by()).expect("add");
		let now = entry(&store, "alice", "phone").expect("entry");
		assert_ne!(now.account_id, asked.account_id);
		let code = still(&store, "alice", &asked).expect_err("another holder");
		assert_eq!(refusal(code), refusal(ExitCode::from(2)));
	}
}
