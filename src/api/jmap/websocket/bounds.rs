//! What one JMAP WebSocket may cost the server: how many a caller may hold
//! open at once, and how long one may sit without a frame.
//!
//! A socket that has been upgraded keeps its place in the listener's
//! connection count for as long as it lives, and nothing else ends it while
//! the client stays silent, so both bounds are enforced here.

use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::super::Principal;
use super::super::caller_slots::{CallerSlot, Work};
use crate::api::state::ApiState;

/// Sockets one caller may hold open at once, the same cap as the event-source
/// streams ([`super::super::event_source::MAX_STREAMS_PER_CALLER`]). A client
/// needs one socket; the rest is room for a reconnect that overlaps the old
/// connection while it is still being torn down.
pub(crate) const MAX_SOCKETS_PER_CALLER: usize = 4;

/// How long a socket may go without any frame, ping and pong included, before
/// the server closes it with 1001 (going away). The server sends no pings of
/// its own, so a client that wants an idle socket kept sends one inside this
/// window. It matches the longest event-source ping interval.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How often an idle socket asks again whether its credential still holds,
/// so a password change or sign-out ends it well inside a minute.
pub(crate) const CREDENTIAL_TICK: Duration = Duration::from_secs(30);

/// A slot for one more socket of the caller behind `principal`, or the `429`
/// that refuses the upgrade, naming the limit it applied (RFC 8620 §3.6.1).
// The refusal is a whole response and is only built on the unhappy path.
#[allow(clippy::result_large_err)]
pub(super) fn take_slot(state: &ApiState, principal: &Principal) -> Result<CallerSlot, Response> {
	let Some(owner) = super::super::push_subscription::owner_of(state, principal) else {
		return Err(super::super::jmap_error(
			StatusCode::FORBIDDEN,
			"forbidden",
			"no caller identity",
		));
	};
	CallerSlot::take_for(state, &owner, Work::WebSocket, MAX_SOCKETS_PER_CALLER).ok_or_else(|| {
		let problem = super::super::limits::problem(
			"maxConcurrentWebSockets",
			StatusCode::TOO_MANY_REQUESTS,
			"too many open WebSockets for this credential",
		);
		(StatusCode::TOO_MANY_REQUESTS, axum::Json(problem)).into_response()
	})
}

/// How long a close frame may take to leave the socket. A peer that does not
/// read cannot hold the task longer than this.
pub(crate) const CLOSE_SEND_LIMIT: Duration = Duration::from_secs(5);

/// The reason sent with the policy close of a socket whose credential stopped
/// holding.
pub(super) const CREDENTIAL_REASON: &str = "the credential for this connection is no longer valid";

/// Sends one close frame with `code` and `reason`, giving up after
/// [`CLOSE_SEND_LIMIT`]; the caller ends the socket either way.
pub(super) async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
	let frame = CloseFrame {
		code,
		reason: reason.into(),
	};
	tokio::time::timeout(CLOSE_SEND_LIMIT, socket.send(Message::Close(Some(frame))))
		.await
		.ok();
}

/// The next message of `socket`, or `None` when the connection ended, sat
/// idle for [`IDLE_TIMEOUT`], or its credential stopped holding (`still_valid`,
/// asked before every message is returned and every `credential_tick` while
/// idle). A socket whose credential stopped holding is sent a policy close,
/// and one that sat idle for [`IDLE_TIMEOUT`] is sent a going-away close. A
/// message received when the credential stopped holding is returned, so the
/// caller can refuse it. The timer restarts at every message, and runs on the
/// runtime clock.
/// What woke [`recv_or_idle`]: a frame, the end of the connection, or the wait
/// running out with no frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arrival {
	Frame,
	Ended,
	Quiet,
}

/// What [`recv_or_idle`] does after one wake-up.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
	/// Return the frame to the caller.
	Deliver,
	/// Send a close frame with this code and reason, then end the socket.
	Close(u16, &'static str),
	/// Nothing to act on yet: wait for the next frame or tick.
	Wait,
	/// The connection ended: return without a close frame.
	Ended,
}

/// Decides one wake-up of an upgraded socket. `left` is the time still allowed
/// before the idle close and `credential_holds` says whether the credential
/// still holds. A frame is always delivered, so the caller can answer one that
/// arrives after the credential stopped holding with a refusal before it
/// closes; a silent socket is closed as idle once `left` is spent, and until
/// then it is closed as soon as the credential stops holding.
pub(super) fn decide(arrival: Arrival, left: Duration, credential_holds: bool) -> Step {
	match arrival {
		Arrival::Ended => Step::Ended,
		Arrival::Frame => Step::Deliver,
		Arrival::Quiet if left.is_zero() => Step::Close(close_code::AWAY, "idle"),
		Arrival::Quiet if credential_holds => Step::Wait,
		Arrival::Quiet => Step::Close(close_code::POLICY, CREDENTIAL_REASON),
	}
}

/// The next frame of `socket`, or `None` when the connection ended, sat idle
/// for [`IDLE_TIMEOUT`], or its credential stopped holding (`still_valid`,
/// asked at every wake-up). A socket whose credential stopped holding is sent a
/// policy close, and one that sat idle for [`IDLE_TIMEOUT`] is sent a
/// going-away close. A frame received when the credential stopped holding is
/// returned, so the caller can refuse it. The timer restarts at every frame,
/// and runs on the runtime clock.
pub(super) async fn recv_or_idle(
	socket: &mut WebSocket,
	credential_tick: Duration,
	still_valid: impl Fn() -> bool,
) -> Option<Message> {
	let started = tokio::time::Instant::now();
	loop {
		let wait = IDLE_TIMEOUT
			.saturating_sub(started.elapsed())
			.min(credential_tick);
		let (arrival, frame) = match tokio::time::timeout(wait, socket.recv()).await {
			Ok(Some(Ok(message))) => (Arrival::Frame, Some(message)),
			Ok(_) => (Arrival::Ended, None),
			Err(_) => (Arrival::Quiet, None),
		};
		let left = IDLE_TIMEOUT.saturating_sub(started.elapsed());
		match decide(arrival, left, still_valid()) {
			Step::Deliver => return frame,
			Step::Close(code, reason) => {
				close(socket, code, reason).await;
				return None;
			}
			Step::Wait => {}
			Step::Ended => return None,
		}
	}
}
