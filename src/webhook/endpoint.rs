//! One webhook endpoint: its HTTP client, URL and signing secret. The
//! server-wide webhook and each tenant's are one of these apiece, built the
//! same way, so a tenant's URL passes the destination policy the
//! server-wide one does.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use super::admission::{FirstAttempts, MAX_FIRST_ATTEMPTS_PER_ENDPOINT};
use super::{WebhookError, destination, sign};

/// Waits before the first, second and third retry. A failed event is tried
/// at most four times in all, so the last retry comes about two and a half
/// minutes after the first attempt.
pub(super) const RETRY_DELAYS: [Duration; 3] = [
	Duration::from_secs(5),
	Duration::from_secs(30),
	Duration::from_secs(120),
];

/// Retry tasks one endpoint may hold at once. A receiver that is down fills
/// its own bound and nothing else: the bound belongs to the endpoint, not to
/// the webhook or to the process. It is not divided between the webhooks of a
/// tenant: the process has no total of retries for them to fill.
pub(super) const MAX_PENDING_RETRIES: usize = 64;

/// Where one receiver is reached and how its requests are signed.
#[derive(Clone)]
pub(super) struct Endpoint {
	client: reqwest::Client,
	url: String,
	secret: Option<String>,
	/// One permit per retry task this endpoint has in flight.
	pub(super) permits: Arc<Semaphore>,
	/// The waits before each retry: [`RETRY_DELAYS`] unless a test shortens them.
	pub(super) delays: [Duration; 3],
	/// The places of the first attempts.
	pub(super) first: FirstAttempts,
}

/// The result of one POST.
pub(super) enum Attempt {
	/// A 2xx answer: the receiver has the event.
	Sent,
	/// A failure a later attempt may cure. The text is the reason for the log.
	Transient(String),
	/// A failure a later attempt would only repeat.
	Final(String),
}

impl Endpoint {
	/// The endpoint a configured section names: the section says whether a
	/// private destination is allowed, and the endpoint follows.
	pub(super) fn from_section(section: &crate::config::Webhook) -> Result<Self, WebhookError> {
		Self::build(
			&section.url,
			section.secret.clone(),
			section.allow_private_webhooks,
		)
	}

	pub(super) fn build(
		url: &str,
		secret: Option<String>,
		allow_private: bool,
	) -> Result<Self, WebhookError> {
		destination::check_url(url, allow_private).map_err(WebhookError::Destination)?;
		let mut builder = reqwest::Client::builder()
			.timeout(Duration::from_secs(15))
			// Never follow a redirect: the POST carries the signature and the
			// event, and a 307 would resend both wherever the endpoint (or
			// whoever took it over) points, an internal address included.
			.redirect(reqwest::redirect::Policy::none())
			// The addresses the host name resolves to are checked as well:
			// a name that points inside the networks of this host is as
			// private as the address it spells.
			.dns_resolver(Arc::new(destination::DestinationResolver {
				allow_private,
				#[cfg(test)]
				scripted: None,
			}));
		if !allow_private {
			// The proxy of the environment resolves the name itself and
			// connects to the address it chooses, so neither the check above
			// nor the resolver would see the address the event reaches. The
			// client that refuses private destinations goes to the endpoint
			// directly; the one that allows them uses the proxy as any
			// other client does.
			//
			// A kept connection is reused without a new lookup, so a retry
			// over one would not see a name that now points somewhere else.
			// The client that refuses private destinations opens a connection
			// for every attempt, and each attempt resolves the name again.
			builder = builder.no_proxy().pool_max_idle_per_host(0);
		}
		let client = builder.build()?;
		Ok(Endpoint {
			client,
			url: url.to_string(),
			secret,
			permits: Arc::new(Semaphore::new(MAX_PENDING_RETRIES)),
			first: FirstAttempts::new(MAX_FIRST_ATTEMPTS_PER_ENDPOINT),
			delays: RETRY_DELAYS,
		})
	}

	/// The same endpoint as one of `webhooks` that share the places of the
	/// first attempts.
	pub(super) fn sharing(mut self, webhooks: usize) -> Self {
		let places = MAX_FIRST_ATTEMPTS_PER_ENDPOINT / webhooks.max(1);
		self.first = FirstAttempts::new(places.max(1));
		self
	}

	/// The same endpoint with other waits before its retries, for tests.
	#[cfg(test)]
	pub(super) fn with_delays(mut self, delays: [Duration; 3]) -> Self {
		self.delays = delays;
		self
	}

	/// One POST of an already serialized body and report what came back.
	/// Only a 2xx is success. A redirect is never followed and is final, as
	/// is every status other than 408, 429 and 5xx, which pass for a receiver
	/// that is busy or restarting. A failure to connect passes, unless the
	/// destination policy refused the address: a refusal is final. A timeout
	/// and any other transport error are final, since the receiver may have
	/// the event already.
	pub(super) async fn post_once(&self, body: Vec<u8>) -> Attempt {
		match self.request(body).send().await {
			Ok(response) => {
				let status = response.status();
				if status.is_success() {
					Attempt::Sent
				} else if status.is_redirection() {
					Attempt::Final(format!("HTTP {status}; redirects are not followed"))
				} else if is_busy(status) {
					Attempt::Transient(format!("HTTP {status}"))
				} else {
					Attempt::Final(format!("HTTP {status}"))
				}
			}
			Err(error) => {
				let transient = error.is_connect() && !refused_by_policy(&error);
				// The URL is left out of the reason: it is logged.
				let reason = error.without_url().to_string();
				if transient {
					Attempt::Transient(reason)
				} else {
					Attempt::Final(reason)
				}
			}
		}
	}

	/// The signed POST for a serialized event body. The signature is computed
	/// here, so each attempt carries one made from its own body.
	pub(super) fn request(&self, body: Vec<u8>) -> reqwest::RequestBuilder {
		let mut request = self
			.client
			.post(&self.url)
			.header(reqwest::header::CONTENT_TYPE, "application/json");
		if let Some(secret) = &self.secret {
			request = request.header("X-Webhook-Signature", sign(secret, &body));
		}
		request.body(body)
	}
}

/// A status that says the receiver is busy or not ready yet.
fn is_busy(status: reqwest::StatusCode) -> bool {
	status == reqwest::StatusCode::REQUEST_TIMEOUT
		|| status == reqwest::StatusCode::TOO_MANY_REQUESTS
		|| status.is_server_error()
}

/// Whether the connect failure came from the destination policy, which
/// refused every address the name resolved to.
fn refused_by_policy(error: &reqwest::Error) -> bool {
	let mut cause = std::error::Error::source(error);
	while let Some(current) = cause {
		if current.is::<destination::NoReachableAddress>() {
			return true;
		}
		if let Some(io) = current.downcast_ref::<std::io::Error>()
			&& io
				.get_ref()
				.is_some_and(|inner| inner.is::<destination::NoReachableAddress>())
		{
			return true;
		}
		cause = current.source();
	}
	false
}
