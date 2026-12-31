//! The admission of the blocking work of a DAV request.
//!
//! A job submitted to the blocking pool is not cancelled when its request is
//! dropped, and the pool's queue has no limit. So the jobs that read and
//! search calendars and cards ask for a place first, and the place travels
//! with the job.

use std::sync::LazyLock;
use std::time::Duration;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::OwnedSemaphorePermit;

use crate::api::PasswordGate;

/// How long a request waits for a place, a lock or its job.
pub(in crate::webdav) const WAIT: Duration = Duration::from_secs(30);

/// Jobs of signed-in users that run at once, and the line behind them.
static PLACES: LazyLock<PasswordGate> = LazyLock::new(|| PasswordGate::new(64, 256));

/// Why a job gave no result.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::webdav) enum Refused {
	/// No place, or no result, in time.
	Busy,
	/// The job panicked.
	Failed,
}

impl Refused {
	/// The answer to send.
	pub(in crate::webdav) fn response(self) -> Response {
		match self {
			Self::Busy => busy(),
			Self::Failed => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
		}
	}
}

/// `503` asking the client to try again.
pub(in crate::webdav) fn busy() -> Response {
	(
		StatusCode::SERVICE_UNAVAILABLE,
		[(header::RETRY_AFTER, "10")],
	)
		.into_response()
}

/// Runs the job of a signed-in request, or of the server's own delivery.
pub(in crate::webdav) async fn blocking<T: Send + 'static>(
	work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refused> {
	run(&PLACES, WAIT, work).await
}

/// Runs `work` in a place of `gate` under one deadline of `limit`. The place
/// is given back when the job ends, not when the caller is dropped.
async fn run<T: Send + 'static>(
	gate: &PasswordGate,
	limit: Duration,
	work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refused> {
	let deadline = tokio::time::Instant::now() + limit;
	let place = enter(gate, deadline).await?;
	spawn(place, deadline, work).await
}

async fn enter(
	gate: &PasswordGate,
	deadline: tokio::time::Instant,
) -> Result<OwnedSemaphorePermit, Refused> {
	tokio::time::timeout_at(deadline, gate.enter())
		.await
		.ok()
		.flatten()
		.ok_or(Refused::Busy)
}

async fn spawn<T: Send + 'static>(
	place: OwnedSemaphorePermit,
	deadline: tokio::time::Instant,
	work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refused> {
	let job = tokio::task::spawn_blocking(move || {
		let _place = place;
		work()
	});
	match tokio::time::timeout_at(deadline, job).await {
		Err(_) => Err(Refused::Busy),
		Ok(joined) => joined.map_err(|_| Refused::Failed),
	}
}

#[cfg(test)]
mod tests;
