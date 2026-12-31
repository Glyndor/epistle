//! The request for the release index. It carries no identifier: a `GET` of
//! the index and one of its signature, with a `User-Agent` of just `epistle`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::state::{self, State};
use super::{Index, MAX_BODY, Rejected, open, release_key};
use crate::webhook::destination;

/// The whole check: both requests and their redirects.
const TIMEOUT: Duration = Duration::from_secs(10);

/// An Ed25519 signature is 64 bytes.
const MAX_SIGNATURE: usize = 64;

/// The redirects one request follows.
const MAX_REDIRECTS: usize = 5;

/// Why a check gave no new index.
#[derive(Debug)]
pub(crate) enum Failure {
	/// The address could not be read.
	Unreachable(String),
	/// What it answered was not taken.
	Rejected(Rejected),
	/// The state file of the check could not be read or written.
	State(String),
}

impl std::fmt::Display for Failure {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Failure::Unreachable(reason) => write!(f, "cannot read the release index: {reason}"),
			Failure::Rejected(rejected) => write!(f, "{rejected}"),
			Failure::State(reason) => write!(f, "cannot record the check: {reason}"),
		}
	}
}

/// Where the index is read and the key it must be signed with.
pub(crate) struct Source {
	url: String,
	key: Vec<u8>,
	client: reqwest::Client,
}

impl Source {
	/// The index at `url`, signed with the release key. Only public
	/// addresses are connected to, redirects included.
	pub(crate) fn release(url: &str) -> Result<Source, String> {
		Source::build(url, release_key(), false)
	}

	/// A test server on the loopback interface, signed with `key`.
	#[cfg(test)]
	pub(crate) fn local(url: &str, key: Vec<u8>) -> Source {
		Source::build(url, key, true).expect("client")
	}

	/// [`Source::local`] with the address policy of the release source.
	#[cfg(test)]
	pub(crate) fn guarded(url: &str, key: Vec<u8>) -> Source {
		Source::build(url, key, false).expect("client")
	}

	fn build(url: &str, key: Vec<u8>, allow_private: bool) -> Result<Source, String> {
		let redirects = reqwest::redirect::Policy::custom(move |attempt| {
			if attempt.previous().len() > MAX_REDIRECTS {
				attempt.error("too many redirects")
			} else if follows(attempt.url(), allow_private) {
				attempt.follow()
			} else {
				attempt.error("redirect to an address that is not a public https one")
			}
		});
		let client = reqwest::Client::builder()
			.timeout(TIMEOUT)
			.user_agent("epistle")
			.referer(false)
			// A proxy would resolve the name itself, past the check below.
			.no_proxy()
			.redirect(redirects)
			.dns_resolver(Arc::new(destination::DestinationResolver {
				allow_private,
				#[cfg(test)]
				scripted: None,
			}))
			.build()
			.map_err(|error| error.to_string())?;
		Ok(Source {
			url: url.to_string(),
			key,
			client,
		})
	}

	/// The verified index, within [`TIMEOUT`].
	pub(crate) async fn fetch(&self) -> Result<Index, Failure> {
		tokio::time::timeout(TIMEOUT, self.both())
			.await
			.map_err(|_| Failure::Unreachable("no answer in time".to_string()))?
	}

	/// The index and its signature, verified.
	async fn both(&self) -> Result<Index, Failure> {
		let url = reqwest::Url::parse(&self.url)
			.map_err(|error| Failure::Unreachable(error.to_string()))?;
		let mut signature_url = url.clone();
		signature_url.set_path(&format!("{}.sig", url.path()));
		let body = self.read(url, MAX_BODY).await?;
		let signature = self.read(signature_url, MAX_SIGNATURE).await?;
		open(&body, &signature, &self.key).map_err(Failure::Rejected)
	}

	/// The body at `url`, read no further than `limit` bytes.
	async fn read(&self, url: reqwest::Url, limit: usize) -> Result<Vec<u8>, Failure> {
		let unreachable =
			|error: reqwest::Error| Failure::Unreachable(error.without_url().to_string());
		let mut response = self.client.get(url).send().await.map_err(unreachable)?;
		if !response.status().is_success() {
			return Err(Failure::Unreachable(format!("HTTP {}", response.status())));
		}
		let mut body = Vec::new();
		while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
			if body.len() + chunk.len() > limit {
				return Err(Failure::Rejected(Rejected::TooLarge));
			}
			body.extend_from_slice(&chunk);
		}
		Ok(body)
	}
}

/// Whether a redirect to `url` is followed. A name is judged again by the
/// resolver; an address written in the URL never reaches it, so it is judged
/// here.
pub(super) fn follows(url: &reqwest::Url, allow_private: bool) -> bool {
	allow_private
		|| (url.scheme() == "https" && destination::private_address(url.as_str()).is_none())
}

/// Ask `source` for the index and record the answer in `data_dir`. An answer
/// that is not taken leaves the previous index in place. A failure does not
/// mark the checks as failing when another one succeeded while it was asking.
pub(crate) async fn check(data_dir: &Path, source: &Source, now: u64) -> Result<State, Failure> {
	// An unreadable state is reported by the write below.
	let succeeded = state::load(data_dir)
		.ok()
		.map(|state| state.success_generation);
	let fetched = source.fetch().await;
	let (state, outcome) = state::update(data_dir, |state| {
		state.attempted_at = Some(now);
		let outcome = fetched.and_then(|index| state.accept(index, now).map_err(Failure::Rejected));
		if outcome.is_err() && Some(state.success_generation) == succeeded {
			state.failing_since.get_or_insert(now);
		}
		(state.clone(), outcome)
	})
	.map_err(|error| Failure::State(error.to_string()))?;
	outcome.map(|()| state)
}
