//! Web Key Directory (draft-koch-openpgp-webkey-service): a mail client asks
//! the domain of an address for its OpenPGP key, over HTTPS, on the listener
//! that serves the client setup documents.
//!
//! Both forms are served: `openpgpkey.<domain>` with the domain in the path,
//! and `<domain>` itself. `[wkd]` switches it on, by domain.
//!
//! An address without a key and an address that does not exist are one case
//! here: neither is in the index, so both are answered by the same lookup with
//! the same bytes, and no request reads the disk for the address it names.
//! The index is made again when it is older than [`MAX_AGE`]. A request that
//! finds such an index waits `STALE_WAIT` for the refresh, then is answered
//! from the index made before while it is younger than [`MAX_MISSED_AGE`]; a
//! request with no usable index waits `REFRESH_WAIT` and fails if the refresh
//! has not published by then. The age of an index counts from the end of its
//! scan, so a key withdrawn while a scan runs can be served for up to
//! `MAX_MISSED_AGE` plus the time of that scan (60 s plus the scan in
//! production). Past that bound the answer is an error. A scan that does not end within
//! `SCAN_LIMIT` is abandoned and its mark cleared; a scan blocked on a file
//! system that does not answer keeps its thread, so at most
//! `MAX_BLOCKED_SCANS` such scans run at once, and no new scan starts beyond
//! that.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use tokio::sync::Notify;

use crate::directory_store::DirectoryHandle;
use crate::directory_store::public_keys::{self, KeyKind};
use crate::editable::LiveConfig;

/// The age at which the index is made again, so the longest an added key takes
/// to show. A removed key is served until the index that holds it is replaced or
/// is older than [`MAX_MISSED_AGE`], which is up to 60 s plus the time of a scan.
pub const MAX_AGE: Duration = Duration::from_secs(30);

/// The alphabet of z-base-32.
const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// The name a local part is asked for by: the z-base-32 of the SHA-1 of the
/// local part with its ASCII letters in lower case.
pub fn hash(local: &str) -> String {
	let digest = digest(
		&SHA1_FOR_LEGACY_USE_ONLY,
		local.to_ascii_lowercase().as_bytes(),
	);
	zbase32(digest.as_ref())
}

fn zbase32(bytes: &[u8]) -> String {
	let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
	let (mut buffer, mut bits) = (0_u32, 0_u32);
	for &byte in bytes {
		buffer = ((buffer << 8) | u32::from(byte)) & 0x1fff;
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
		}
	}
	if bits > 0 {
		out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
	}
	out
}

/// The keys by domain and then by the hash of the local part.
type Keys = HashMap<String, HashMap<String, Vec<u8>>>;

/// The longest a request with no usable index waits for a refresh.
#[cfg(not(test))]
const REFRESH_WAIT: Duration = Duration::from_secs(30);
#[cfg(test)]
const REFRESH_WAIT: Duration = Duration::from_secs(5);

/// The longest a request waits for a refresh when the index it finds is stale.
const STALE_WAIT: Duration = Duration::from_secs(2);

/// The oldest index served when a refresh outlasts the wait of a request.
pub const MAX_MISSED_AGE: Duration = Duration::from_secs(60);

// A stale index must still be within the bound after the wait: the bound
// covers the age of the index when the request arrives plus the wait.
const _: () = assert!(
	MAX_MISSED_AGE.as_secs() > MAX_AGE.as_secs() + STALE_WAIT.as_secs(),
	"MAX_MISSED_AGE must exceed MAX_AGE plus STALE_WAIT"
);

/// The longest a scan may run before it is abandoned.
#[cfg(not(test))]
const SCAN_LIMIT: Duration = Duration::from_secs(60);
#[cfg(test)]
const SCAN_LIMIT: Duration = Duration::from_secs(6);

/// Abandoned scans still running: a scan blocked on a file system that does not
/// answer cannot be stopped, so no scan starts while this many are running.
const MAX_BLOCKED_SCANS: usize = 2;

/// The cached index and the refresh in progress. The lock is held only to
/// read or change these, never across a scan or a wait.
#[derive(Default)]
struct IndexState {
	cache: Option<(Instant, Arc<Keys>)>,
	/// Set while one refresh runs; woken when it ends, whatever its outcome.
	refreshing: Option<Arc<Notify>>,
}

impl IndexState {
	fn fresh(&self) -> Option<Arc<Keys>> {
		self.cache
			.as_ref()
			.filter(|(made, _)| made.elapsed() < MAX_AGE)
			.map(|(_, keys)| Arc::clone(keys))
	}

	/// The index made before, while it is within [`MAX_MISSED_AGE`].
	fn former(&self) -> Option<Arc<Keys>> {
		self.cache
			.as_ref()
			.filter(|(made, _)| made.elapsed() < MAX_MISSED_AGE)
			.map(|(_, keys)| Arc::clone(keys))
	}
}

type KeyIndex = Arc<Mutex<IndexState>>;

/// Test hook: each scan announces itself, then waits for a permit, and the
/// first scan after `fail` is set fails.
#[cfg(test)]
struct Gate {
	permits: tokio::sync::Semaphore,
	scans: std::sync::atomic::AtomicUsize,
	fail: std::sync::atomic::AtomicBool,
	panic: std::sync::atomic::AtomicBool,
	index: KeyIndex,
}

#[cfg(test)]
impl Gate {
	fn new() -> Self {
		Self {
			permits: tokio::sync::Semaphore::new(0),
			scans: std::sync::atomic::AtomicUsize::new(0),
			fail: std::sync::atomic::AtomicBool::new(false),
			panic: std::sync::atomic::AtomicBool::new(false),
			index: KeyIndex::default(),
		}
	}
}

#[derive(Clone)]
struct Wkd {
	live: Arc<LiveConfig>,
	directory: DirectoryHandle,
	index: KeyIndex,
	/// The scans on a blocking thread that have not returned.
	running: Arc<AtomicUsize>,
	#[cfg(test)]
	gate: Option<Arc<Gate>>,
}

/// Counts a blocking scan as running until its thread returns.
struct Running(Arc<AtomicUsize>);

impl Running {
	fn start(counter: &Arc<AtomicUsize>) -> Self {
		counter.fetch_add(1, Ordering::SeqCst);
		Self(Arc::clone(counter))
	}
}

impl Drop for Running {
	fn drop(&mut self) {
		self.0.fetch_sub(1, Ordering::SeqCst);
	}
}

/// The wait of a request that finds a stale index is [`STALE_WAIT`]; one that
/// finds no usable index waits [`REFRESH_WAIT`].
fn wait_for(state: &IndexState) -> Duration {
	if state.former().is_some() {
		STALE_WAIT
	} else {
		REFRESH_WAIT
	}
}

/// A wait for `notify`, registered at once so that a wake-up sent before the
/// wait is first polled is not lost.
fn waiting_on(notify: Arc<Notify>) -> impl Future<Output = ()> {
	let mut waiting = Box::pin(notify.notified_owned());
	waiting.as_mut().enable();
	waiting
}

/// Ends a refresh when its task finishes or unwinds: clears the mark and wakes
/// the waiters, so a scan that panics does not leave later requests waiting.
struct Ending {
	index: KeyIndex,
	notify: Arc<Notify>,
}

impl Drop for Ending {
	fn drop(&mut self) {
		self.index
			.lock()
			.unwrap_or_else(PoisonError::into_inner)
			.refreshing = None;
		self.notify.notify_waiters();
	}
}

impl Wkd {
	/// The index in use. When it is missing or too old, one refresh runs for
	/// all requests; it runs as its own task, so a request that is cancelled
	/// does not stop it, and its result is published for the next request.
	async fn keys(&self) -> std::io::Result<Arc<Keys>> {
		let mut limit = None;
		let mut waited = false;
		loop {
			let (waiting, deadline) = {
				let mut state = self.index.lock().unwrap_or_else(PoisonError::into_inner);
				if let Some(keys) = state.fresh() {
					return Ok(keys);
				}
				let deadline =
					*limit.get_or_insert_with(|| tokio::time::Instant::now() + wait_for(&state));
				let waiting = match state.refreshing.clone() {
					// A refresh is running, possibly one started after a waiter
					// was woken by a failed one: this request waits for it too.
					Some(notify) => waiting_on(notify),
					// Nothing runs after this request already waited: the refresh
					// it waited for failed, and the index made before still serves
					// while it is within the bound.
					None if waited => {
						return state.former().ok_or_else(|| {
							std::io::Error::other("the key directory refresh failed")
						});
					}
					None => {
						let notify = Arc::new(Notify::new());
						state.refreshing = Some(Arc::clone(&notify));
						self.refresh(Arc::clone(&notify));
						waiting_on(notify)
					}
				};
				(waiting, deadline)
			};
			waited = true;
			if tokio::time::timeout_at(deadline, waiting).await.is_err() {
				// The refresh outlasted the wait: the index made before serves
				// while it is within the bound, else the request fails.
				let state = self.index.lock().unwrap_or_else(PoisonError::into_inner);
				return state.former().ok_or_else(|| {
					std::io::Error::new(
						std::io::ErrorKind::TimedOut,
						"the key directory refresh is still running",
					)
				});
			}
		}
	}

	/// Run one scan as its own task, publish its result and wake the waiters.
	fn refresh(&self, notify: Arc<Notify>) {
		let wkd = self.clone();
		tokio::spawn(async move {
			let _ending = Ending {
				index: Arc::clone(&wkd.index),
				notify,
			};
			let result = match tokio::time::timeout(SCAN_LIMIT, wkd.scan()).await {
				Ok(result) => result,
				Err(_) => {
					static ABANDONED: std::sync::Once = std::sync::Once::new();
					ABANDONED.call_once(|| {
						tracing::warn!("a key directory scan did not end in time and is abandoned");
					});
					Err(std::io::Error::new(
						std::io::ErrorKind::TimedOut,
						"the key directory scan did not end",
					))
				}
			};
			let mut state = wkd.index.lock().unwrap_or_else(PoisonError::into_inner);
			match result {
				Ok(keys) => state.cache = Some((Instant::now(), Arc::new(keys))),
				Err(error) => tracing::warn!(%error, "the key directory cannot be read"),
			}
		});
	}

	async fn scan(&self) -> std::io::Result<Keys> {
		#[cfg(test)]
		if let Some(gate) = &self.gate {
			gate.scans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
			if let Ok(permit) = gate.permits.acquire().await {
				permit.forget();
			}
			if gate.panic.swap(false, std::sync::atomic::Ordering::SeqCst) {
				panic!("the scan panicked");
			}
			if gate.fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
				return Err(std::io::Error::other("the scan failed"));
			}
		}
		if self.running.load(Ordering::SeqCst) >= MAX_BLOCKED_SCANS {
			return Err(std::io::Error::other(
				"earlier key directory scans have not ended",
			));
		}
		let running = Running::start(&self.running);
		let config = self.live.current();
		let directory = self.directory.current();
		tokio::task::spawn_blocking(move || {
			let _running = running;
			let domains = config.wkd_domains();
			let mut keys = Keys::new();
			for published in public_keys::published(&config.data_dir, &directory, &domains)? {
				if published.key.kind != KeyKind::Openpgp {
					continue;
				}
				// Several certificates of one address are one answer, one
				// after the other.
				keys.entry(published.domain)
					.or_default()
					.entry(hash(&published.local))
					.or_default()
					.extend(published.key.bytes()?);
			}
			Ok::<_, std::io::Error>(keys)
		})
		.await
		.map_err(std::io::Error::other)?
	}

	/// Whether keys are served for `domain`, in lower case.
	fn serves(&self, domain: &str) -> bool {
		self.live
			.current()
			.wkd_domains()
			.iter()
			.any(|served| served.eq_ignore_ascii_case(domain))
	}

	async fn key(&self, domain: &str, hash: &str) -> Response {
		if !self.serves(domain) {
			return StatusCode::NOT_FOUND.into_response();
		}
		let keys = match self.keys().await {
			Ok(keys) => keys,
			Err(error) => {
				tracing::warn!(%error, "the key directory cannot be read");
				return StatusCode::INTERNAL_SERVER_ERROR.into_response();
			}
		};
		match keys.get(domain).and_then(|of| of.get(hash)) {
			Some(key) => (
				[
					(header::CONTENT_TYPE, "application/octet-stream"),
					(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
				],
				key.clone(),
			)
				.into_response(),
			None => StatusCode::NOT_FOUND.into_response(),
		}
	}

	fn policy(&self, domain: &str) -> Response {
		if !self.serves(domain) {
			return StatusCode::NOT_FOUND.into_response();
		}
		(
			[
				(header::CONTENT_TYPE, "text/plain"),
				(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
			],
			"",
		)
			.into_response()
	}
}

/// The domain the request was sent to, for the form that names none in its
/// path: the `Host` without its port, in lower case.
fn host_of(headers: &HeaderMap) -> String {
	let host = headers
		.get(header::HOST)
		.and_then(|value| value.to_str().ok())
		.unwrap_or_default();
	let name = host.split_once(':').map_or(host, |(name, _)| name);
	name.trim_end_matches('.').to_ascii_lowercase()
}

/// The routes of a client setup listener over the hosted domains of `live`,
/// with the key directory added when the listener speaks TLS. Keys are not
/// served over plain HTTP, where whoever is on the path could put another key
/// in the answer.
pub fn served_on(live: &Arc<LiveConfig>, tls: bool, directory: DirectoryHandle) -> Router {
	let base = crate::autodiscovery::router_live(live);
	if !tls {
		return base;
	}
	base.merge(router(live, directory))
}

/// The routes of the key directory, over the keys of the accounts that
/// `directory` delivers to.
pub fn router(live: &Arc<LiveConfig>, directory: DirectoryHandle) -> Router {
	routes(Wkd {
		live: Arc::clone(live),
		directory,
		index: Arc::default(),
		running: Arc::default(),
		#[cfg(test)]
		gate: None,
	})
}

/// [`router`] whose scans wait on `gate`, and whose index is `gate`'s.
#[cfg(test)]
fn gated_router(live: &Arc<LiveConfig>, directory: DirectoryHandle, gate: Arc<Gate>) -> Router {
	routes(Wkd {
		live: Arc::clone(live),
		directory,
		index: Arc::clone(&gate.index),
		running: Arc::default(),
		gate: Some(gate),
	})
}

fn routes(state: Wkd) -> Router {
	Router::new()
		.route("/.well-known/openpgpkey/hu/{hash}", get(direct_key))
		.route("/.well-known/openpgpkey/policy", get(direct_policy))
		.route(
			"/.well-known/openpgpkey/{domain}/hu/{hash}",
			get(advanced_key),
		)
		.route(
			"/.well-known/openpgpkey/{domain}/policy",
			get(advanced_policy),
		)
		.with_state(state)
}

async fn direct_key(
	State(wkd): State<Wkd>,
	headers: HeaderMap,
	Path(hash): Path<String>,
) -> Response {
	wkd.key(&host_of(&headers), &hash).await
}

async fn direct_policy(State(wkd): State<Wkd>, headers: HeaderMap) -> Response {
	wkd.policy(&host_of(&headers))
}

async fn advanced_key(
	State(wkd): State<Wkd>,
	Path((domain, hash)): Path<(String, String)>,
) -> Response {
	wkd.key(&domain.to_ascii_lowercase(), &hash).await
}

async fn advanced_policy(State(wkd): State<Wkd>, Path(domain): Path<String>) -> Response {
	wkd.policy(&domain.to_ascii_lowercase())
}

#[cfg(test)]
mod tests;
