//! The ban-aware half of [`Directory`]: attaching the shared ban store and
//! the authentication entry points that consult it before hashing. Kept in
//! its own file so `mod.rs` stays readable; it is a child module so the
//! private helpers of the directory remain reachable.
//!
//! Two shared operations live here and are used by every password-based
//! authentication path (PLAIN/LOGIN today, SCRAM-SHA-256 the moment it
//! calls into the directory):
//!
//! - [`Directory::check_ban`] is the "consult the ban store before any
//!   credential lookup" half. It checks the IP first (no lookup), then the
//!   account (a single `credentials` lookup). A ban refusal returns
//!   [`BanOutcome::Banned`] and the caller must NOT add a strike.
//! - [`Directory::record_ban_outcome`] is the "write the outcome back"
//!   half. A success clears both subjects, a credential failure records a
//!   strike against both.
//!
//! Together they form the shared authentication gate: PLAIN/LOGIN wraps
//! them around `authenticate_local`, SCRAM wraps them around the SCRAM
//! proof, and both key the ban store the same way (`ip:<peer>` and
//! `account:<login>`).

use super::local::Held;
use super::*;
use crate::antispam::bans;

/// The result of consulting the ban store before any credential work.
/// A ban refusal is a distinct outcome from a credential failure and must
/// not add a strike; the caller returns the wire failure (no oracle) and
/// does not call `record_ban_outcome`.
#[derive(Debug)]
pub enum BanOutcome {
	/// The subject is not banned. `account` is the resolved account name
	/// when the login resolved locally, `None` for an unknown login.
	Clear {
		/// The account the ban check resolved, or `None` if the login is
		/// unknown locally. The caller uses this to key the account side
		/// of the outcome recording.
		account: Option<String>,
	},
	/// The subject is banned. The audit event has already been emitted
	/// (see `log_banned`); the caller returns the wire failure and does
	/// not call `record_ban_outcome`.
	Banned,
	/// The account is banned, but the (account, network) pair is on the
	/// bypass list: the caller is allowed to proceed with the credential
	/// check, exactly as if there were no ban. The account ban stays
	/// active; only the network the owner has used before lifts the
	/// short-circuit. Without an `ip`, or for a network that is not on
	/// the list, the result is [`BanOutcome::Banned`]. From any other
	/// network the response is identical to a banned subject, so the
	/// ban does not become an oracle for guessing passwords from
	/// elsewhere.
	BannedButKnown {
		/// The account the ban check resolved. The caller uses this
		/// to key the credential check and the success-side
		/// `record_ban_outcome` call.
		account: String,
	},
}

impl Directory {
	/// The stand-in account name an unknown login is counted under so it does
	/// the ban store work a real one does: `?` (not a character an account
	/// name can hold) and a keyed hash of the login. Each unknown login has
	/// counters and bans of its own, like a real account, so neither a pile
	/// of unknown logins sharing one row nor a ban on one of them is visible
	/// from another. The key lives only in this process.
	pub(crate) fn decoy_account(login: &str) -> String {
		use ring::hmac;
		static KEY: std::sync::OnceLock<hmac::Key> = std::sync::OnceLock::new();
		let key = KEY.get_or_init(|| {
			let bytes: [u8; 32] = ring::rand::generate(&ring::rand::SystemRandom::new())
				.map(|random| random.expose())
				.unwrap_or([0u8; 32]);
			hmac::Key::new(hmac::HMAC_SHA256, &bytes)
		});
		let tag = hmac::sign(key, login.to_ascii_lowercase().as_bytes());
		tag.as_ref()[..12]
			.iter()
			.fold(String::from("?"), |mut s, b| {
				use std::fmt::Write;
				let _ = write!(s, "{b:02x}");
				s
			})
	}

	/// Attach the shared ban store consulted on every password
	/// authentication attempt. `None` (the default) keeps the per-connection
	/// three-strikes counters as the only defence; with `[database]`
	/// configured the `serve` builder wires in a [`PgBanStore`].
	///
	/// [`PgBanStore`]: crate::antispam::bans::PgBanStore
	pub fn with_ban_store(
		mut self,
		store: std::sync::Arc<dyn crate::antispam::bans::BanStore>,
	) -> Self {
		self.ban_store = Some(store);
		self
	}

	/// The ban store attached to this directory, if any. Public so the
	/// listener tests can substitute a fake.
	pub fn ban_store(&self) -> Option<&std::sync::Arc<dyn crate::antispam::bans::BanStore>> {
		self.ban_store.as_ref()
	}

	/// Verify a login, falling back to the account's app passwords when the
	/// primary password fails. `ip` is the client address used to enforce an app
	/// password's CIDR allowlist (an allowlisted app password is unusable
	/// without it). `protocol` tags the authentication path (SMTP submission,
	/// IMAP, POP3, ManageSieve, the API, OAuth approval, or WebDAV) so an
	/// account with a per-account `allowed_protocols` set can sign in only
	/// through a protocol it actually opts into; every other path returns
	/// `None` here, mirroring the wire-level no-oracle for an unknown account.
	///
	/// Fail-closed and no user-enumeration oracle: an unknown login returns
	/// `None` from [`Directory::credentials`] before any hashing, exactly as a
	/// known account whose primary and every app password mismatch; both end in
	/// `None`. The app-password fallback runs only for a resolved account, so it
	/// does not change the unknown-vs-known timing class. The protocol
	/// allowlist runs on the resolved account name, so a "wrong protocol" and
	/// a "wrong password" share the same wire outcome.
	///
	/// LDAP is consulted last and only when the local credential path yields no
	/// match: local and SQL accounts authenticate without an LDAP round trip, and
	/// an LDAP-only login (no local entry) still gets a live bind. The LDAP path
	/// fails closed to `None` (unknown user and bad password are indistinguishable).
	///
	/// The structured audit event is emitted on the way out, with the
	/// resolved account (or `unknown` for a failure) and the login the client
	/// presented; never the plaintext password nor the TOTP code.
	pub fn authenticate_with_ip(
		&self,
		login: &str,
		password: &str,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> Option<String> {
		self.authenticate_with_ip_full(login, password, ip, protocol)
			.map(|(account, _label)| account)
	}

	/// Like [`Directory::authenticate_with_ip`], but also returns the
	/// label of the app password that authenticated. Callers that need
	/// per-credential overrides (`save_sent`, ...) use the label to look
	/// them up; primary-password logins return `None` so the caller
	/// falls through to the account-wide default. LDAP-bind logins also
	/// return `None` (LDAP does not surface the credential that matched,
	/// so the per-credential override cannot apply).
	pub fn authenticate_with_ip_full(
		&self,
		login: &str,
		password: &str,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> Option<(String, Option<String>)> {
		match self.authenticate_verdict(login, password, ip, protocol) {
			hash_gate::Verdict::Admitted { account, label } => Some((account, label)),
			hash_gate::Verdict::Refused | hash_gate::Verdict::Busy => None,
		}
	}

	/// Like [`Directory::authenticate_with_ip_full`], but tells a refusal from
	/// a sign-in turned away because the password-check gate was full. Only
	/// the sessions that can answer with a temporary failure call it.
	pub fn authenticate_verdict(
		&self,
		login: &str,
		password: &str,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> hash_gate::Verdict {
		// Ban check first: an active ban on the client IP or on the
		// account is the answer, so the password verifier is never reached.
		// The check runs before the credentials lookup so a banned IP
		// cannot probe unknown logins either. The wire response is the
		// generic "authentication failed" (no oracle), and the audit log
		// records the rule that fired. A ban refusal is distinct from a
		// credential failure: the strike count and ban expiry do not
		// move, so the ban keeps ending when it was going to end.
		//
		// The bypass list lets a banned account sign in from a network
		// the owner has used before: the credential check still runs,
		// the response shape is the same, and only the network the
		// owner has proven themselves from lifts the short-circuit.
		// The flag travels with the success path so a successful
		// sign-in via the bypass does not lift the ban row: the ban
		// must stay in force for any other client that connects from
		// another network.
		let ban_outcome = self.check_ban(login, ip, protocol);
		let bypassed = matches!(ban_outcome, BanOutcome::BannedButKnown { .. });
		let resolved_account = match ban_outcome {
			BanOutcome::Banned => {
				self.record_auth_outcome(login, None, ip, protocol);
				return hash_gate::Verdict::Refused;
			}
			BanOutcome::BannedButKnown { account } => {
				// The account ban is bypassed for this request, not
				// lifted. The audit event for the ban stays in place
				// (the check that fired is still in effect for any
				// other client) and the credential check still has
				// to admit or refuse the attempt on its own merits.
				Some(account)
			}
			BanOutcome::Clear { account } => account,
		};
		// From here to the strike this sign-in runs alone among those that
		// share a subject with it, so the guess behind it is not verified once
		// the ban it would have joined is already armed. Without it a burst
		// as wide as the password gate passes the question above together.
		let _together = match self.hold_strike_locks(login, resolved_account.as_deref(), ip) {
			Ok(held) => held,
			Err(strike_locks::Crowded) => {
				self.note_gate_rejection(protocol);
				return hash_gate::Verdict::Busy;
			}
		};
		// The hashing runs off the async worker and a few at a time. A check
		// turned away for lack of a place verified nothing: it moves no
		// strike, it is not a failed login, and the session says "try again".
		//
		// A check that waited for its place asks the store again before it
		// hashes: a burst passes the first question all at once, so without
		// this the guesses queued behind the one that earned the ban would
		// all be counted, and one client could push an account past its own
		// limit.
		let Ok(waited) = self.hash_gate.run(|| {
			let again = self.check_ban(login, ip, protocol);
			if matches!(again, BanOutcome::Banned) {
				return None;
			}
			let bypassed_now = matches!(again, BanOutcome::BannedButKnown { .. });
			Some((
				self.authenticate_local(login, password, ip, protocol),
				bypassed_now,
			))
		}) else {
			self.note_gate_rejection(protocol);
			return hash_gate::Verdict::Busy;
		};
		let Some((local, bypassed_now)) = waited else {
			self.record_auth_outcome(login, None, ip, protocol);
			return hash_gate::Verdict::Refused;
		};
		// A ban armed while this check waited is bypassed for this request
		// the same way one found by the first question is: a success must
		// not lift it for the other clients.
		let bypassed = bypassed || bypassed_now;
		// Left undecided, as an LDAP busy is: no strike, not a failed login.
		if matches!(local, Err(Held::Busy)) {
			crate::api::log_auth_busy(login, ip, protocol, crate::api::Busy::SecondFactor);
			return hash_gate::Verdict::Busy;
		}
		// Refused like any other from here on, LDAP included, without the strike.
		let unstruck = matches!(local, Err(Held::Unreadable));
		let local_or_ldap = match local.ok().flatten() {
			Some(found) => Some(found),
			// Local/SQL credentials did not match: try the live LDAP bind, if any.
			None => match self.ldap.as_ref().map(|ldap| {
				// A bind is network I/O: give the worker up while it waits.
				crate::util::blocking::may_block(|| ldap.authenticate(login, password))
			}) {
				None | Some(Ok(None)) => None,
				// The bind runs for every login, so its cost and a busy
				// directory say nothing about which accounts are local. Its
				// yes never counts for a local account, by the login given or
				// by the name the directory answered with.
				Some(Ok(Some(account))) => (!self.claimed_locally(login)
					&& !self.claimed_locally(&account))
				.then_some((account, None)),
				// The directory could not be asked in time. The answer is the
				// same for every login, local credential or not, so it says
				// nothing about which logins exist. It is no verdict on the
				// credential, but an attempt that reached the directory cost
				// it a connection, so it counts against the client: a client
				// that keeps the directory slow cannot guess for free. One
				// that never left the queue cost nothing and counts for
				// nothing.
				Some(Err(busy)) => {
					// The password check above ran and refused, and the
					// directory could not decide. What counts depends on what
					// was decided:
					// - A local credential was checked and refused: a failed
					//   login like any other, against the account and the
					//   client, so downing or saturating the directory is no
					//   way to guess its password for free.
					// - Nothing else was decided (a login only the directory
					//   holds, or nobody): it counts against the client alone,
					//   never the account, or an outage would lock out people
					//   whose passwords are right, and only when the attempt
					//   used a directory connection. One that never left the
					//   queue, or found no directory to reach, counts for
					//   nothing: otherwise saturating or downing the
					//   directory would lock out every client behind it.
					// `auth.busy` is written for every login, with the same
					// fields.
					let reached = busy == crate::directory_store::LdapBusy::Reached;
					crate::api::log_auth_busy(
						login,
						ip,
						protocol,
						crate::api::Busy::Ldap { reached },
					);
					if self.credentials(login).is_some() {
						self.record_auth_outcome(login, None, ip, protocol);
						if !unstruck {
							self.record_ban_outcome(
								login,
								resolved_account.as_deref(),
								false,
								bypassed,
								ip,
								protocol,
							);
						}
					} else if reached {
						self.record_client_failure(ip, protocol);
					}
					return hash_gate::Verdict::Busy;
				}
			},
		};
		let verified = local_or_ldap.and_then(|(account, label)| {
			// The account rules run after the local/LDAP credential
			// check resolves an account, on whichever one answered: an
			// account the rules refuse returns None exactly like a wrong
			// password, so the wire response says nothing about why.
			self.admit_login(&account, protocol, Proof::Password)
				.then_some((account, label))
		});
		let verified_account = verified.as_ref().map(|(account, _)| account.as_str());
		self.record_auth_outcome(login, verified_account, ip, protocol);
		if let Some((account, Some(label))) = &verified {
			self.note_app_password_use(account, label, ip, protocol);
		}
		// Key the account-side strike on the account the credential check
		// resolved; fall back to whatever the ban check saw when the
		// password check rejected a known login (e.g. wrong password, an
		// app-password CIDR miss, a protocol allowlist denial). An unknown
		// login never reaches the account side.
		let account_for_record = verified_account.or(resolved_account.as_deref());
		if !unstruck {
			self.record_ban_outcome(
				login,
				account_for_record,
				verified.is_some(),
				bypassed,
				ip,
				protocol,
			);
		}
		match verified {
			Some((account, label)) => hash_gate::Verdict::Admitted { account, label },
			None => hash_gate::Verdict::Refused,
		}
	}

	/// The stripes of the subjects a sign-in of `login` strikes: the client,
	/// the account as seen from the client, and the account (a stand-in for an
	/// unknown login, as in [`Directory::record_ban_outcome`]). None without a
	/// ban store, which has nothing to keep together.
	fn hold_strike_locks(
		&self,
		login: &str,
		account: Option<&str>,
		ip: Option<std::net::IpAddr>,
	) -> Result<strike_locks::Held<'_>, strike_locks::Crowded> {
		let subjects = self.strike_subjects(login, account, ip);
		self.strike_locks.hold(&subjects)
	}

	/// The subjects a sign-in takes the strike locks of: the client, the
	/// account seen from the client, and the account. A login that names no
	/// account takes the locks of a decoy account derived from the login.
	fn strike_subjects(
		&self,
		login: &str,
		account: Option<&str>,
		ip: Option<std::net::IpAddr>,
	) -> Vec<String> {
		let mut subjects = Vec::with_capacity(3);
		if self.ban_store.is_some() {
			if let Some(ip) = ip {
				subjects.push(bans::subject_client(ip));
			}
			let decoy;
			let account = match account {
				Some(account) => Some(account),
				None if login.is_empty() => None,
				None => {
					decoy = Self::decoy_account(login);
					Some(decoy.as_str())
				}
			};
			if let Some(account) = account {
				subjects.push(bans::subject_pair(account, ip));
				subjects.push(bans::subject_account(account));
			}
		}
		subjects
	}

	/// The strike locks of a SCRAM exchange of `name` from `ip`: the stripes a
	/// password sign-in of that login takes (see [`Directory::authenticate_verdict`]).
	/// A real exchange holds those of its account. A refused one holds those of
	/// the account it is counted against, or those of the login as presented when
	/// no account is resolved, and those of the login when a ban refuses it, as a
	/// password sign-in of an unknown login does. An exchange holds them from its
	/// ban question at client-final to its answer, so a burst of proofs for one
	/// account is counted one at a time and a refused login waits in the same line.
	/// A full line answers [`strike_locks::Crowded`] and counts the rejection at
	/// the gate, as a password sign-in does.
	pub(crate) fn hold_scram_strikes(
		&self,
		name: &str,
		refusal: Option<&ScramRefusal>,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> Result<strike_locks::Held<'_>, strike_locks::Crowded> {
		let account = match refusal {
			None => Some(name),
			Some(ScramRefusal::Banned) => None,
			Some(ScramRefusal::Denied { account }) => account.as_deref(),
		};
		let mut subjects = self.strike_subjects(name, account, ip);
		// A banned login also takes the locks of the account it resolves to, so
		// its exchange waits in the same line as that account's sign-ins, and
		// the two kinds of exchange take the stripes in one order.
		if let Some(ScramRefusal::Banned) = refusal
			&& let Some((real, _)) = self.credentials(name)
		{
			subjects.extend(self.strike_subjects(&real, Some(real.as_str()), ip));
		}
		self.strike_locks
			.hold(&subjects)
			.inspect_err(|_| self.note_gate_rejection(protocol))
	}

	/// The shared ban check that every password-based authentication path
	/// runs before any credential lookup. PLAIN/LOGIN call it via
	/// [`Directory::authenticate_with_ip`]; SCRAM calls it directly in the
	/// client-first handler so the SCRAM credential lookup never happens
	/// for a banned subject.
	///
	/// The IP check runs first and needs no lookup; the account check
	/// resolves the login once and consults the account ban row. A
	/// ban refusal returns [`BanOutcome::Banned`] and the audit event
	/// (`auth.banned`) has already been emitted; the caller must not call
	/// `record_ban_outcome` for it.
	pub fn check_ban(
		&self,
		login: &str,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) -> BanOutcome {
		let Some(store) = self.ban_store.as_ref() else {
			return BanOutcome::Clear {
				account: self.credentials(login).map(|(account, _)| account),
			};
		};
		let now_secs = unix_now_secs();
		if let Some(ip) = ip {
			// The exact address is always asked about: that is where an
			// operator's manual ban or allow entry for one host lives. For
			// IPv6 the /64 the failures are counted under is asked about too,
			// unless the host itself is on the allow list: a neighbour in its
			// /64 that earned a ban must not lock it out.
			let mut subjects = vec![bans::subject_ip(ip)];
			if ip.is_ipv6() && !block_on_async(store.is_allow_listed(ip)) {
				subjects.push(bans::subject_client(ip));
			}
			for subject in subjects {
				if let Some(info) = block_on_async(store.is_banned(&subject, now_secs)) {
					self.log_banned(
						"ip",
						&ip.to_string(),
						&info.reason,
						info.until_secs,
						protocol,
					);
					return BanOutcome::Banned;
				}
			}
		}
		// Resolve the account name before consulting its ban rows so
		// unknown logins cannot probe bans on accounts they cannot
		// authenticate as.
		let account = self.credentials(login).map(|(account, _)| account);
		// An unknown login asks the store about a stand-in account all the
		// same, and ignores the answer: with PostgreSQL each question is a round
		// trip, and one asked only for real accounts would tell them apart.
		let decoy;
		let subject_account = match account.as_deref() {
			Some(account) => account,
			// No login at all (a malformed first message) has nothing to hide.
			None if login.is_empty() => return BanOutcome::Clear { account },
			None => {
				decoy = Self::decoy_account(login);
				&decoy
			}
		};
		let subjects = [
			("pair", bans::subject_pair(subject_account, ip)),
			("account", bans::subject_account(subject_account)),
		];
		for (kind, subject) in subjects {
			if let Some(info) = block_on_async(store.is_banned(&subject, now_secs)) {
				// Only the real account (not the stand-in for an unknown
				// login) has rows in the bypass list, so the lookup is
				// gated on the login resolving locally. The check asks
				// the store; the store says `false` on a database error
				// (fail closed), so a ban stays a ban.
				// A ban an operator placed by hand is a decision, not a
				// consequence of failed attempts: it is never bypassed,
				// whatever network the request comes from.
				// The bypass lifts the account ban only. A pair ban
				// (`account|client`) caps failures from one network, so a
				// known network still needs the cap: without it an attacker
				// on a shared NAT or a known VPN could guess without limit.
				let bypassable = info.reason != bans::MANUAL_REASON;
				let bypassed = bypassable
					&& kind == "account"
					&& account.is_some()
					&& ip.is_some()
					&& block_on_async(store.is_known_network(
						subject_account,
						ip.expect("ip present"),
						now_secs,
					));
				if bypassed {
					// The ban row is still in force for any other
					// client; what we record is that this single
					// request was admitted by the bypass, not by the
					// absence of a ban. The audit event for the
					// bypass carries the rule that fired and the
					// network the request came from, so an operator
					// can correlate one log line with the same line
					// in the ban table.
					if let Some(account) = &account {
						self.log_banned_bypass(
							kind,
							account,
							&info.reason,
							info.until_secs,
							ip.expect("ip present"),
							protocol,
						);
					}
					return BanOutcome::BannedButKnown {
						account: subject_account.to_string(),
					};
				}
				if let Some(account) = &account {
					self.log_banned(kind, account, &info.reason, info.until_secs, protocol);
				}
				return BanOutcome::Banned;
			}
		}
		BanOutcome::Clear { account }
	}

	/// Emit a structured audit event when a ban fires. Distinct from
	/// `record_auth_outcome`: the latter is the per-attempt login outcome
	/// (succeeded/failed), while this one names the rule that fired so an
	/// operator can correlate one log line with the same line in the ban
	/// table.
	fn log_banned(
		&self,
		kind: &str,
		identifier: &str,
		reason: &str,
		until_secs: u64,
		protocol: crate::config::Protocol,
	) {
		// An address is logged as it is; an account only by its pseudonym.
		let identifier = if kind == "ip" {
			identifier.to_string()
		} else {
			crate::log_id::account(identifier)
		};
		tracing::info!(
			target: "epistle::auth",
			event = "auth.banned",
			kind = %kind,
			identifier = %identifier,
			reason = %reason,
			until_secs = %until_secs,
			protocol = protocol.as_str(),
			"authentication refused by ban"
		);
	}

	/// Emit a structured audit event when a ban is in force but the
	/// request is admitted by the known-network bypass. The event is
	/// distinct from `auth.banned` so a log filter can tell a refusal
	/// from a bypass lift; the network is included so an operator can
	/// correlate the bypass lift with a row in the bypass list.
	fn log_banned_bypass(
		&self,
		kind: &str,
		identifier: &str,
		reason: &str,
		until_secs: u64,
		network: std::net::IpAddr,
		protocol: crate::config::Protocol,
	) {
		// Only an account ban is bypassed, so this is always an account.
		let identifier = crate::log_id::account(identifier);
		tracing::info!(
			target: "epistle::auth",
			event = "auth.banned_bypass",
			kind = %kind,
			identifier = %identifier,
			reason = %reason,
			until_secs = %until_secs,
			network = %network,
			protocol = protocol.as_str(),
			"authentication admitted by the known-network bypass"
		);
	}

	/// Count one failure against the client's address alone, for an attempt
	/// that cost the server a password check but decided nothing about any
	/// account. See [`Self::record_ban_outcome`] for the full record.
	pub fn record_client_failure(
		&self,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) {
		let (Some(store), Some(ip)) = (self.ban_store.as_ref(), ip) else {
			return;
		};
		if block_on_async(store.is_allow_listed(ip)) {
			return;
		}
		block_on_async(store.record_failure(
			&bans::subject_client(ip),
			protocol.as_str(),
			unix_now_secs(),
		));
	}

	/// After the authentication outcome is known, write it back to the
	/// shared ban store. A credential failure records against both the IP
	/// (when known) and the resolved account; a success clears both. A
	/// ban refusal is NOT recorded here (the caller never reaches this
	/// method for a ban refusal), so the strike count and the ban
	/// expiry stay where they were.
	///
	/// `bypassed` says the credential check was admitted by the
	/// known-network bypass ([`BanOutcome::BannedButKnown`]) rather than
	/// the absence of a ban. A success that came through the bypass
	/// refreshes the `(account, network)` row in the bypass list but
	/// does NOT call `clear_success`: lifting the account ban here
	/// would un-ban the attacker who tripped it from another network,
	/// and lifting the pair row would reset the per-IP cap from this
	/// network. The ban must stay in force for any other client; the
	/// bypass only lets the owner through for this one request.
	///
	/// `account` is the account the ban check or the credential check
	/// resolved; `None` when the login did not resolve locally, so the
	/// account-side strike is skipped and only the IP-side strike lands.
	pub fn record_ban_outcome(
		&self,
		login: &str,
		account: Option<&str>,
		success: bool,
		bypassed: bool,
		ip: Option<std::net::IpAddr>,
		protocol: crate::config::Protocol,
	) {
		let Some(store) = self.ban_store.as_ref() else {
			return;
		};
		let now_secs = unix_now_secs();
		let protocol_str = protocol.as_str();
		if success {
			// A success clears what the account and this account-from-this-
			// client pair had accumulated. It never clears the client: a
			// client that owns one account must not be able to reset its
			// own count between guesses at others.
			//
			// The bypass list is also written here, but only after a
			// full successful sign-in (with the credential check done
			// and the second factor accepted, if any). The write is
			// throttled inside the store so a hot sign-in pattern does
			// not pay a round trip per request, and it only happens for
			// the IP the listener actually saw. An unknown login never
			// reaches here (the caller routed it through the stand-in
			// account, which is not the real account name).
			if let Some(account) = account {
				if !bypassed {
					block_on_async(store.clear_success(&bans::subject_pair(account, ip), now_secs));
					block_on_async(store.clear_success(&bans::subject_account(account), now_secs));
				}
				if let Some(ip) = ip {
					block_on_async(store.record_known_network(account, ip, now_secs));
				}
			}
			return;
		}
		// An allow-listed client is exempt from the bans on its address and on
		// the pair too: it may be a proxy that many users share, and five typos
		// from them must not lock one account's owner out of the proxy. What it
		// is not exempt from is the account's own ceiling (four times the
		// threshold), or a trusted network could guess without limit.
		let allowed = ip.is_some_and(|ip| block_on_async(store.is_allow_listed(ip)));
		if let Some(ip) = ip
			&& !allowed
		{
			block_on_async(store.record_failure(&bans::subject_client(ip), protocol_str, now_secs));
		}
		// An unknown login is counted on a stand-in account (never read back),
		// so it writes what a real one does; see `check_ban`.
		let decoy;
		let account = match account {
			Some(account) => account,
			None if login.is_empty() => return,
			None => {
				decoy = Self::decoy_account(login);
				&decoy
			}
		};
		if !allowed {
			block_on_async(store.record_failure(
				&bans::subject_pair(account, ip),
				protocol_str,
				now_secs,
			));
		}
		// Every failure also counts against the account, at a threshold several
		// times the client's (see `ACCOUNT_THRESHOLD_FACTOR`): a guess spread
		// over many clients, none enough to be banned, still ends in a ban,
		// and one client alone is stopped by its own counters long before.
		block_on_async(store.record_failure(
			&bans::subject_account(account),
			protocol_str,
			now_secs,
		));
	}
}
