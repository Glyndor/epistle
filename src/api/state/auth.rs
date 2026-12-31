//! Bearer checks on [`ApiState`]: whether a bearer is the configured static
//! token, whether an API key admits it for a scope, and the reach that
//! follows.
//!
//! The configured token's hash may be a legacy argon2id one, so comparing a
//! bearer against it is expensive. The bearer middleware does that once per
//! request and records the answer in [`MatchedAuth::configured`]; everything
//! after it (the account-bound gate, the principal, the per-call scope
//! checks) reads that answer and only walks the API keys, whose hashes are
//! SHA-256.

use super::ApiState;
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::error::ApiError;
use crate::util::secret::Secret;

impl ApiState {
	/// Whether any non-expired, IP-permitted API key's hash matches `token`
	/// from `client_ip` and carries at least one of `acceptable_scopes`.
	/// Fail-closed: an expired, IP-restricted or under-scoped key that does
	/// not match is no different from no key at all. The configured token is
	/// not considered here; see [`Self::bearer_is_configured_async`].
	///
	/// Pass a single-element slice when the route is unambiguous (e.g.
	/// `POST /api/v1/send` is always `Send`); pass a multi-element slice
	/// when the coarse path/method inference is ambiguous and the handler
	/// will tighten (e.g. `POST /jmap/api`, where the actual scope depends on
	/// the JMAP method in the request body).
	pub(super) fn key_authorizes(
		&self,
		token: &str,
		client_ip: Option<std::net::IpAddr>,
		acceptable_scopes: &[Scope],
	) -> bool {
		let keys = self.inner.api_keys.snapshot();
		let matched = keys
			.iter()
			.find(|key| key.admits_any(token, client_ip, now(), acceptable_scopes));
		if let Some(key) = matched
			&& key.scopes.is_empty()
		{
			self.warn_legacy_key_once(&key.label);
		}
		matched.is_some()
	}

	/// Whether `token` is a key that is valid from `client_ip` (right secret,
	/// not expired, inside its network) but covers none of `acceptable_scopes`.
	/// The credential is good; the route is not one it may use.
	pub(super) fn key_lacks_scope(
		&self,
		token: &str,
		client_ip: Option<std::net::IpAddr>,
		acceptable_scopes: &[Scope],
	) -> bool {
		self.inner.api_keys.snapshot().iter().any(|key| {
			key.admits_credential(token, client_ip, now()) && !key.covers_any(acceptable_scopes)
		})
	}

	/// Emit the one-time-per-key warning for legacy (un-scoped) keys. The
	/// state is shared across requests (it lives behind an `Arc`), so the
	/// `Mutex<HashSet>` deduplicates: an operator who restarts will see one
	/// warning per legacy key per process lifetime, not one per request.
	fn warn_legacy_key_once(&self, label: &str) {
		let mut warned = self
			.inner
			.legacy_warned
			.lock()
			.unwrap_or_else(|p| p.into_inner());
		if warned.insert(label.to_string()) {
			tracing::warn!(
				key_label = label,
				"API key has no scopes; granting full legacy access. \
				 Scopes will be required in a future release; rotate this key \
				 with `--scope read|write|send` to keep its blast radius small."
			);
		}
	}

	/// Re-check `principal` against `scope`. Used by handlers whose scope
	/// cannot be inferred from path+method (most JMAP method calls: the same
	/// `POST /jmap/api` route serves reads, writes and outbound submissions
	/// depending on the request body, so the middleware's coarse inference
	/// defaults to passing any scoped key and lets each handler tighten it).
	/// The middleware never calls this; the path/method inference it does is
	/// enough for the routes that reach it.
	///
	/// The scopes the principal carries were read from the same API key
	/// snapshot as the rest of its reach, so the scope check and the reach
	/// check can never disagree about which key authenticated the request.
	/// The configured static token carries every scope by design.
	pub fn require_scope_for_principal(
		&self,
		principal: &Principal,
		scope: Scope,
	) -> Result<(), ApiError> {
		if principal.admits_scope(scope) {
			Ok(())
		} else {
			Err(ApiError::unauthenticated())
		}
	}

	/// Whether `token` from `client_ip` passes the middleware for a route
	/// that needs one of `acceptable_scopes`: the configured token, or a key
	/// [`Self::key_authorizes`] admits.
	#[cfg(test)]
	pub(super) fn authorizes(
		&self,
		token: &str,
		client_ip: Option<std::net::IpAddr>,
		acceptable_scopes: &[Scope],
	) -> bool {
		self.bearer_is_configured(token) || self.key_authorizes(token, client_ip, acceptable_scopes)
	}

	/// Whether `token` is the configured static token, synchronously. Tests
	/// use it; the bearer middleware uses [`Self::bearer_is_configured_async`].
	#[cfg(test)]
	pub(super) fn bearer_is_configured(&self, token: &str) -> bool {
		super::CONFIGURED_HASH_CHECKS.with(|checks| checks.set(checks.get() + 1));
		let Some(hash) = self.inner.token_hash.as_deref() else {
			return false;
		};
		if hash.starts_with("sha256:") {
			self.configured_by_digest(token)
		} else {
			crate::smtp::auth::verify_password(hash, token)
		}
	}
}

/// Too many wrong-looking tokens are already waiting for an argon2.
#[derive(Debug)]
pub(super) struct ArgonBusy;

impl ApiState {
	/// [`Self::bearer_is_configured`] for the middleware: the same answer, but
	/// a legacy argon2id hash is verified off the async workers
	/// and at most [`super::MAX_CONCURRENT_ARGON2`] at a time.
	///
	/// Why a gate and not a budget: the operator's real token must never be
	/// refused because of what others sent, and a budget anyone can fill does
	/// exactly that. A gate bounds the CPU a flood of wrong tokens can take
	/// (two cores' worth, the rest of the requests wait their turn) and
	/// refuses nobody. Once the real token has verified, its SHA-256 is kept
	/// and a wrong bearer costs a digest comparison, with no argon2 at all.
	pub(super) async fn bearer_is_configured_async(
		&self,
		token: &str,
		client_ip: Option<std::net::IpAddr>,
	) -> Result<bool, ArgonBusy> {
		#[cfg(test)]
		super::CONFIGURED_HASH_CHECKS.with(|checks| checks.set(checks.get() + 1));
		let Some(hash) = self.inner.token_hash.as_deref() else {
			return Ok(false);
		};
		if hash.starts_with("sha256:") {
			return Ok(self.configured_by_digest(token));
		}
		let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
		if let Some(known) = self.inner.configured_digest.get() {
			return Ok(crate::util::constant_time::eq(known, digest.as_ref()));
		}
		let mut known = [0u8; 32];
		known.copy_from_slice(digest.as_ref());
		// A bounded queue: a flood waits at most this long, and the request
		// that would be one too many is refused instead of piling up.
		let _waiting = super::auth_queue::Waiting::enter(
			&self.inner.argon2_waiting,
			client_ip,
			self.inner.argon2_queue_max,
		)
		.ok_or(ArgonBusy)?;
		let Ok(permit) = std::sync::Arc::clone(&self.inner.argon2_gate)
			.acquire_owned()
			.await
		else {
			return Ok(false);
		};
		// Someone ahead of us in the queue may have just learned the token.
		if let Some(real) = self.inner.configured_digest.get() {
			return Ok(crate::util::constant_time::eq(real, &known));
		}
		let (state, bearer) = (self.clone(), token.to_string());
		// The permit travels into the blocking task: it is released when the
		// argon2 ends, not when this request is dropped, so a client that
		// hangs up cannot start the next verification while one still runs.
		let verified = tokio::task::spawn_blocking(move || {
			let _permit = permit;
			#[cfg(test)]
			state.argon2_run_started();
			let verified = state
				.inner
				.token_hash
				.as_deref()
				.is_some_and(|hash| crate::smtp::auth::verify_password(hash, &bearer));
			#[cfg(test)]
			state.argon2_run_ended();
			if verified {
				let _ = state.inner.configured_digest.set(known);
			}
			verified
		})
		.await
		.unwrap_or(false);
		Ok(verified)
	}

	/// The `sha256:` hash form: one digest comparison.
	fn configured_by_digest(&self, token: &str) -> bool {
		let Some(expected_hex) = self
			.inner
			.token_hash
			.as_deref()
			.and_then(|hash| hash.strip_prefix("sha256:"))
		else {
			return false;
		};
		let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
		let actual_hex = digest
			.as_ref()
			.iter()
			.fold(String::with_capacity(64), |mut s, b| {
				use std::fmt::Write;
				write!(s, "{b:02x}").ok();
				s
			});
		crate::util::constant_time::eq(expected_hex.as_bytes(), actual_hex.as_bytes())
	}

	#[cfg(test)]
	fn argon2_run_started(&self) {
		use std::sync::atomic::Ordering::SeqCst;
		let stats = &self.inner.argon2_stats;
		stats[0].fetch_add(1, SeqCst);
		let now = stats[1].fetch_add(1, SeqCst) + 1;
		stats[2].fetch_max(now, SeqCst);
	}

	#[cfg(test)]
	fn argon2_run_ended(&self) {
		self.inner.argon2_stats[1].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
	}

	/// Derive the argon2id hash of `prepared`, a password the policy has already
	/// prepared, and, when `scram` is set, its SCRAM verifier. Both come from the
	/// same bytes, on a blocking worker, and behind the gate of the API's password
	/// derivations. The place is asked for first, so a derivation the gate refuses
	/// hashes nothing. With `scram` unset the verifier is `None`, which is what
	/// removes an existing one on a password change, and a verifier that cannot
	/// be salted is a failure, never a stored predictable one.
	pub(crate) async fn derive_password(
		&self,
		prepared: Secret<String>,
		scram: bool,
	) -> Result<(String, Option<crate::smtp::scram::ScramStored>), DeriveError> {
		let place = self
			.inner
			.password_gate
			.enter()
			.await
			.ok_or(DeriveError::Busy)?;
		// The place travels into the blocking task: it is given back when the
		// derivation ends, not when this request is dropped.
		let derived = tokio::task::spawn_blocking(
			move || -> Option<(String, Option<crate::smtp::scram::ScramStored>)> {
				let _place = place;
				let hash = crate::smtp::auth::hash_password(&prepared).ok()?;
				let stored = if scram {
					Some(crate::smtp::scram::ScramStored::with_fresh_salt(&prepared)?)
				} else {
					None
				};
				Some((hash, stored))
			},
		)
		.await;
		derived.ok().flatten().ok_or(DeriveError::Failed)
	}

	/// Run `work` on a blocking thread, in a place of the password gate. The
	/// wait for the place is bounded: past it the answer is `Busy` and nothing
	/// was started. Work that started is awaited to its end and its result is
	/// the answer; it stays bounded because it waits at most for its file
	/// locks, 5 s each, and computes its hashes. The place travels with the
	/// work, so a dropped request does not free it while the work still runs;
	/// a write already begun is not cancelled.
	pub(crate) async fn gated_blocking<T: Send + 'static>(
		&self,
		work: impl FnOnce(&ApiState) -> T + Send + 'static,
	) -> Result<T, DeriveError> {
		let deadline = tokio::time::Instant::now() + GATED_WAIT_LIMIT;
		let place = tokio::time::timeout_at(deadline, self.inner.password_gate.enter())
			.await
			.map_err(|_| DeriveError::Busy)?
			.ok_or(DeriveError::Busy)?;
		// A wait that used the whole deadline starts nothing: the caller is
		// told that nothing was done.
		if tokio::time::Instant::now() >= deadline {
			return Err(DeriveError::Busy);
		}
		let state = self.clone();
		tokio::task::spawn_blocking(move || {
			let _place = place;
			work(&state)
		})
		.await
		.map_err(|_| DeriveError::Failed)
	}

	/// Count a wrong second-factor code from `client_ip` as a failed sign-in:
	/// it spends the same allowance as a wrong bearer token.
	pub(crate) fn count_failed_code(&self, client_ip: Option<std::net::IpAddr>) {
		self.inner
			.auth_limiter
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner())
			.record_failure(client_ip, std::time::Instant::now());
	}
}

/// How long a request waits for a place in the password gate.
const GATED_WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Seconds a refused password write is asked to wait before it is tried again.
pub(crate) const PASSWORD_BUSY_RETRY_SECS: u64 = 1;

/// Why a password derivation the API asked for did not finish.
#[derive(Debug)]
pub(crate) enum DeriveError {
	/// The gate had no place free and its line was full: nothing was hashed.
	Busy,
	/// The argon2id hash or the SCRAM verifier could not be made.
	Failed,
}

impl From<DeriveError> for ApiError {
	fn from(error: DeriveError) -> Self {
		match error {
			DeriveError::Busy => ApiError::rate_limited_with_message(
				"Too many password changes are waiting. Try again shortly.",
				PASSWORD_BUSY_RETRY_SECS,
			),
			DeriveError::Failed => ApiError::internal(),
		}
	}
}

/// The password derivations the API runs at once, and the line behind them.
///
/// A derivation is an argon2id hash and a SCRAM verifier: tens of milliseconds
/// of memory-hard work each. Run on the async workers, a burst of them holds
/// every worker and stalls the listeners that share the runtime, so each one
/// runs on a blocking worker and only as many as the gate admits at once. A
/// request past the places and the line is refused before anything is hashed.
pub(crate) struct PasswordGate {
	running: std::sync::Arc<tokio::sync::Semaphore>,
	/// Requests waiting for a place now.
	waiting: std::sync::atomic::AtomicUsize,
	/// How many requests may wait; the next one is refused.
	max_waiting: usize,
}

impl PasswordGate {
	/// The gate of this host: half its cores at once, at least one, with a line
	/// of the same size.
	pub(crate) fn for_host() -> Self {
		let cores = std::thread::available_parallelism().map_or(1, usize::from);
		let places = (cores / 2).max(1);
		Self::new(places, places)
	}

	/// A gate letting `permits` derivations run at once, with `max_waiting` more
	/// requests in line.
	pub(crate) fn new(permits: usize, max_waiting: usize) -> Self {
		Self {
			running: std::sync::Arc::new(tokio::sync::Semaphore::new(permits)),
			waiting: std::sync::atomic::AtomicUsize::new(0),
			max_waiting,
		}
	}

	/// A place to derive in: at once when one is free, after a wait when the
	/// line has room, and `None` when neither holds. The place is given back when
	/// the permit is dropped.
	pub(crate) async fn enter(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
		if let Ok(permit) = std::sync::Arc::clone(&self.running).try_acquire_owned() {
			return Some(permit);
		}
		let _line = PlaceInLine::take(&self.waiting, self.max_waiting)?;
		std::sync::Arc::clone(&self.running)
			.acquire_owned()
			.await
			.ok()
	}

	/// Test-only: requests waiting for a place now.
	#[cfg(test)]
	pub(crate) fn waiting(&self) -> usize {
		self.waiting.load(std::sync::atomic::Ordering::SeqCst)
	}

	/// Test-only: places free now.
	#[cfg(test)]
	pub(crate) fn free(&self) -> usize {
		self.running.available_permits()
	}
}

/// A place in the line of a [`PasswordGate`], given back on drop, so a request
/// dropped while it waits gives its place back too.
struct PlaceInLine<'a>(&'a std::sync::atomic::AtomicUsize);

impl<'a> PlaceInLine<'a> {
	fn take(waiting: &'a std::sync::atomic::AtomicUsize, max: usize) -> Option<Self> {
		use std::sync::atomic::Ordering::SeqCst;
		if waiting.fetch_add(1, SeqCst) < max {
			Some(Self(waiting))
		} else {
			waiting.fetch_sub(1, SeqCst);
			None
		}
	}
}

impl Drop for PlaceInLine<'_> {
	fn drop(&mut self) {
		self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
	}
}

/// Seconds since the epoch, for key expiry.
fn now() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}
