//! The local half of the password check: the primary password with its TOTP
//! second factor, then the account's app passwords. LDAP and the account
//! rules that apply to every proof live in `bans.rs` and `gate.rs`.

use std::borrow::Cow;

use crate::directory_store::split_recovery_code;

use super::{Directory, Resolution};
use crate::smtp::address::Address;
use crate::util::secret::Judged;

/// Why a local sign-in was left without an answer.
pub(super) enum Held {
	/// The second factor could not be judged in time: its records were busy
	/// or could not be used. Nothing was decided about the sign-in, so it is
	/// neither a wrong password nor a failed login; it answers temporarily.
	Busy,
	/// The password is right and ends in the shape of a recovery code, and the
	/// records that would judge the code cannot be read. The client is refused
	/// as for any sign-in, and no failed login is counted against it.
	Unreadable,
}

/// What a sign-in with a second factor uses up once its password proves right.
enum Proven {
	/// The time step of a TOTP code.
	Step(u64),
	/// The stored hash of a recovery code.
	Recovery(String),
}

impl Directory {
	/// Whether a local account claims `login`, an account name or one of its
	/// addresses. A masked address its owner paused, or one of an earlier
	/// holder, still counts. Such a login is never signed in by the LDAP directory.
	pub(super) fn claimed_locally(&self, login: &str) -> bool {
		let local = |name: &str| {
			let name = name.to_ascii_lowercase();
			self.local_accounts.contains(&name) || self.password_hashes.contains_key(&name)
		};
		if local(login) {
			return true;
		}
		let Ok(address) = Address::parse(login) else {
			return false;
		};
		if self.is_paused_mask(&address) || self.is_refused_mask(&address) {
			return true;
		}
		// Owner lookup: a switched-off domain still names its accounts.
		matches!(
			self.resolve_owner(&address),
			Resolution::Account(account) if local(&account)
		)
	}

	/// The local credential path: primary password (with TOTP when set), then the
	/// account's app passwords. `None` when the login is unknown locally or no
	/// local secret matches. Split out so [`Directory::authenticate_with_ip`] can
	/// fall back to LDAP afterwards. Returns `(account, Option<label>)`:
	/// `label` is `Some` only when the credential that authenticated is an
	/// app password; primary-password logins return `None` so callers
	/// looking up per-credential overrides fall through to the
	/// account-wide default. [`Held`] when the sign-in could not be decided.
	pub(super) fn authenticate_local(
		&self,
		login: &str,
		password: &str,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> Result<Option<(String, Option<String>)>, Held> {
		// A recovery code stands where the TOTP code does. WebDAV clients keep
		// what they send, so it takes none.
		let recovery = match protocol {
			crate::config::Protocol::WebDav => None,
			_ => split_recovery_code(password),
		};
		// Checking a recovery code costs one hash. Every sign-in that ends in
		// the shape of one pays it, whatever the account is.
		let Some((account, hash)) = self.credentials(login) else {
			if recovery.is_some() {
				self.burn_password_check(password);
			}
			self.burn_refusal(password, 0);
			return Ok(None);
		};
		// A disabled account is refused after the credential lookup (which
		// lowercases the bare-login path). It still pays for one hash: a
		// refusal that skipped it would be fast, and the speed would say the
		// account exists and is disabled.
		if self.disabled.contains(&account) {
			if recovery.is_some() {
				self.burn_password_check(password);
			}
			self.burn_refusal(password, 0);
			return Ok(None);
		}
		// The second factor applies to the primary password only; strip and
		// check what stands after it.
		let secret = self.totp.get(&account);
		// Records that cannot be read leave the code not judged. The password
		// before it is still checked. With a right one, a TOTP code that is right by
		// computation answers busy; a recovery code cannot be checked without the
		// records, so it is refused and no failed login is counted.
		let mut undecided = false;
		let (primary, proven) = match secret {
			Some(secret) => match self.second_factor(password, recovery, secret) {
				Ok(Some((pass, proven))) => (Some(pass), proven),
				Ok(None) => (None, None),
				Err(_) => {
					undecided = true;
					let pass = recovery
						.map(|(pass, _)| pass)
						.or_else(|| totp_strip(password, secret).map(|(pass, _)| pass));
					(pass, None)
				}
			},
			None => {
				if recovery.is_some() {
					self.burn_password_check(password);
				}
				(Some(password), None)
			}
		};
		// Compare in the form the storage layer hashed: NFKC under the
		// Unicode policy, as given otherwise. No length or character check
		// here: a stored hash can predate the current rules.
		let prepared: Judged<'_> = match primary {
			Some(candidate) => self.password_policy.login_form(candidate),
			None => Judged::new(Cow::Borrowed("")),
		};
		if prepared.is_empty() {
			// A missing or wrong TOTP code leaves no password to check; the
			// work is still done so the refusal is not quicker than a wrong
			// password.
			self.burn_password_check(password);
		} else {
			#[cfg(test)]
			self.count_password_hash();
			if crate::smtp::auth::verify_password(hash, &prepared) {
				// A right password on an account that may not sign in this way
				// is refused after the same work as a wrong one, and without
				// the SCRAM upgrade a success would do.
				if !self.admit_login(&account, protocol, super::Proof::Password) {
					self.burn_refusal(password, 1);
					return Ok(None);
				}
				if undecided {
					self.burn_refusal(password, 1);
					return Err(if recovery.is_some() {
						Held::Unreadable
					} else {
						Held::Busy
					});
				}
				// A code serves once: of two sign-ins with it at once, the one
				// that loses is refused as a wrong password is. It is spent only
				// once the sign-in is admitted, so a refused attempt keeps it.
				if let (Some(secret), Some(proven)) = (secret, &proven) {
					match self.spend(proven, &account, secret, protocol) {
						Ok(true) => {}
						Ok(false) => {
							self.burn_refusal(password, 1);
							return Ok(None);
						}
						Err(_) => {
							self.burn_refusal(password, 1);
							return Err(Held::Busy);
						}
					}
				}
				self.maybe_upgrade_scram(&account, &prepared);
				self.maybe_rehash_password(&account, hash, &prepared);
				return Ok(Some((account, None)));
			}
		}
		// Primary failed (or its TOTP did): try the account's app passwords. App
		// passwords are not subject to TOTP: they are independent secrets, issued
		// for mail clients. That is why the API refuses them: a session, a token
		// or a device approval obtained there would skip the second factor.
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0);
		let apps = match protocol {
			crate::config::Protocol::Api => &[][..],
			_ => self
				.app_passwords
				.get(&account)
				.map(Vec::as_slice)
				.unwrap_or(&[]),
		};
		for (index, app) in apps.iter().enumerate() {
			#[cfg(test)]
			self.count_password_hash();
			// A protocol its list does not hold is passed over like a wrong
			// secret, so the refusal does the same work and answers the same.
			if app.admits(password, &self.password_policy, ip, now) && app.opens(protocol) {
				if !self.admit_login(&account, protocol, super::Proof::Password) {
					self.burn_refusal(password, 2 + index);
					return Ok(None);
				}
				// The form `admits` just verified: the policy's own.
				let app_form = self.password_policy.login_form(password);
				self.maybe_rehash_app_password(&account, &app.label, &app.hash, &app_form);
				return Ok(Some((account.clone(), Some(app.label.clone()))));
			}
		}
		// The primary password and each app password cost one hash. A refusal
		// pads up to the account with the most, or its time would say how many
		// app passwords this one holds.
		self.burn_refusal(password, 1 + apps.len());
		Ok(None)
	}

	/// Run the stand-in hashes that bring a refusal that already did `done`
	/// password hashes up to the same total as every other refusal: one for the
	/// primary password plus one per app password of the account holding most.
	fn burn_refusal(&self, candidate: &str, done: usize) {
		for _ in done..1 + self.max_app_passwords {
			self.burn_password_check(candidate);
		}
	}

	/// Check `candidate` against a password hash made for this purpose. A login
	/// with no password to check (unknown, disabled, receive-only, a missing
	/// TOTP code) runs this so it costs what a wrong password on a real account
	/// costs: the hash is argon2id with the parameters of a stored one, and the
	/// result is thrown away. Without it the refusal returns in microseconds and
	/// the delay tells an attacker which logins exist.
	fn burn_password_check(&self, candidate: &str) {
		static HASH: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
			use base64::Engine;
			let seed: [u8; 18] = ring::rand::generate(&ring::rand::SystemRandom::new())
				.ok()?
				.expose();
			let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed);
			crate::smtp::auth::hash_password(&password).ok()
		});
		#[cfg(test)]
		{
			self.count_password_decoy();
			self.count_password_hash();
		}
		if let Some(hash) = HASH.as_deref() {
			let _ = crate::smtp::auth::verify_password(hash, candidate);
		}
	}

	/// The password before the code `password` ends with, and what to use up
	/// once it proves right. `None` when the code is missing, wrong or used,
	/// and an error when the records that say so could not be read.
	fn second_factor<'a>(
		&self,
		password: &'a str,
		recovery: Option<(&'a str, &'a str)>,
		secret: &str,
	) -> std::io::Result<Option<(&'a str, Option<Proven>)>> {
		if let Some((pass, code)) = recovery {
			let Some(ledger) = &self.factors else {
				self.burn_password_check(code);
				return Ok(None);
			};
			let found = ledger.match_code(secret, code)?;
			return Ok(found.map(|hash| (pass, Some(Proven::Recovery(hash)))));
		}
		let Some((pass, step)) = totp_strip(password, secret) else {
			return Ok(None);
		};
		let Some(ledger) = &self.factors else {
			return Ok(Some((pass, None)));
		};
		Ok(ledger
			.is_fresh(secret, step)?
			.then_some((pass, Some(Proven::Step(step)))))
	}

	/// Use up `proven`: `Ok(false)` when somebody else did first, and an error
	/// when the records could not be written or the lock was not taken in time.
	fn spend(
		&self,
		proven: &Proven,
		account: &str,
		secret: &str,
		protocol: crate::config::Protocol,
	) -> std::io::Result<bool> {
		let Some(ledger) = &self.factors else {
			return Ok(true);
		};
		match proven {
			Proven::Step(step) => ledger.spend_step(secret, *step),
			Proven::Recovery(hash) => {
				let Some(left) = ledger.spend_code(secret, hash)? else {
					return Ok(false);
				};
				tracing::warn!(
					target: "epistle::auth",
					event = "auth.recovery_code_used",
					account = %crate::log_id::account(account),
					protocol = protocol.as_str(),
					remaining = left,
					"a recovery code signed in"
				);
				Ok(true)
			}
		}
	}
}

/// Strip and verify the trailing 6-digit TOTP code from `password`, returning
/// the remaining password and the step of the code, or `None` if the code is
/// missing or wrong.
fn totp_strip<'a>(password: &'a str, secret: &str) -> Option<(&'a str, u64)> {
	// `str::split_at` panics when its index is not on a UTF-8 character
	// boundary. Splitting by byte length is only safe when the trailing
	// six bytes are ASCII digits: a digit is a single-byte character that
	// cannot be a continuation byte, so the byte before them ends a
	// character by construction. This keeps the split safe for non-ASCII
	// passwords, which the policy is about to admit.
	let bytes = password.as_bytes();
	if bytes.len() < 7 || !bytes[bytes.len() - 6..].iter().all(u8::is_ascii_digit) {
		return None;
	}
	let (pass, code) = password.split_at(bytes.len() - 6);
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0);
	let step = crate::totp::accepted_step(secret, code, now)?;
	Some((pass, step))
}
