//! What one wake-up of an upgraded socket does: a frame, a silent tick, the end
//! of the connection, with the credential holding or not and the idle time
//! spent or not.

use std::future::Future;
use std::time::Duration;

use axum::extract::ws::{Message, close_code};

use super::super::bounds::{Arrival, CREDENTIAL_REASON, IDLE_TIMEOUT, Step, decide};
use super::super::{FrameSink, refuse_within};

const SOME_TIME_LEFT: Duration = Duration::from_secs(120);

#[test]
fn a_frame_is_delivered_while_the_credential_holds() {
	assert_eq!(decide(Arrival::Frame, SOME_TIME_LEFT, true), Step::Deliver);
}

#[test]
fn a_frame_received_after_the_credential_stopped_is_handed_over_to_be_refused() {
	assert_eq!(decide(Arrival::Frame, SOME_TIME_LEFT, false), Step::Deliver);
}

#[test]
fn a_silent_tick_before_the_idle_limit_keeps_a_holding_socket_open() {
	assert_eq!(decide(Arrival::Quiet, SOME_TIME_LEFT, true), Step::Wait);
}

#[test]
fn a_silent_tick_before_the_idle_limit_closes_a_socket_whose_credential_stopped() {
	assert_eq!(
		decide(
			Arrival::Quiet,
			IDLE_TIMEOUT - Duration::from_secs(30),
			false
		),
		Step::Close(close_code::POLICY, CREDENTIAL_REASON)
	);
}

#[test]
fn a_silent_socket_is_closed_as_idle_once_the_limit_is_spent() {
	assert_eq!(
		decide(Arrival::Quiet, Duration::ZERO, true),
		Step::Close(close_code::AWAY, "idle")
	);
}

#[test]
fn the_idle_close_wins_over_a_stopped_credential_once_the_limit_is_spent() {
	assert_eq!(
		decide(Arrival::Quiet, Duration::ZERO, false),
		Step::Close(close_code::AWAY, "idle")
	);
}

#[test]
fn a_closed_connection_ends_without_a_close_frame() {
	assert_eq!(decide(Arrival::Ended, SOME_TIME_LEFT, true), Step::Ended);
	assert_eq!(decide(Arrival::Ended, SOME_TIME_LEFT, false), Step::Ended);
}

/// A peer whose outgoing buffer never drains: every send waits forever.
struct NonReadingPeer;

impl FrameSink for NonReadingPeer {
	fn send_frame(&mut self, _frame: Message) -> impl Future<Output = bool> + Send {
		std::future::pending()
	}
}

const REFUSAL_LIMIT: Duration = Duration::from_secs(5);

#[tokio::test(start_paused = true)]
async fn a_non_reading_peer_does_not_hold_the_refusal_past_its_limit_for_a_text_frame() {
	let mut sink = NonReadingPeer;
	let peer = refuse_within(&mut sink, "{}", REFUSAL_LIMIT);
	let finished = tokio::time::timeout(Duration::from_secs(60), peer).await;
	assert!(finished.is_ok(), "the refusal must end within its limit");
}

#[tokio::test(start_paused = true)]
async fn a_non_reading_peer_does_not_hold_the_refusal_past_its_limit_for_an_empty_text() {
	let mut sink = NonReadingPeer;
	let peer = refuse_within(&mut sink, "", REFUSAL_LIMIT);
	let finished = tokio::time::timeout(Duration::from_secs(60), peer).await;
	assert!(finished.is_ok(), "the refusal must end within its limit");
}

#[test]
fn a_frame_with_no_idle_time_left_is_still_delivered_when_the_credential_stopped() {
	assert_eq!(decide(Arrival::Frame, Duration::ZERO, false), Step::Deliver);
}

/// A peer that reads everything: every frame is kept in the order it was sent.
#[derive(Default)]
struct RecordingPeer {
	sent: Vec<Message>,
}

impl FrameSink for RecordingPeer {
	fn send_frame(&mut self, frame: Message) -> impl Future<Output = bool> + Send {
		self.sent.push(frame);
		std::future::ready(true)
	}
}

#[tokio::test]
async fn a_refused_frame_is_answered_then_closed_with_the_policy_code() {
	let mut peer = RecordingPeer::default();
	refuse_within(&mut peer, "{}", REFUSAL_LIMIT).await;
	assert_eq!(peer.sent.len(), 2, "{:?}", peer.sent);
	assert!(matches!(&peer.sent[0], Message::Text(_)));
	assert!(matches!(
		&peer.sent[1],
		Message::Close(Some(frame))
			if frame.code == close_code::POLICY && frame.reason.as_str() == CREDENTIAL_REASON
	));
}

/// A peer whose first send fails, as a connection that already dropped does.
#[derive(Default)]
struct BrokenPeer {
	attempts: usize,
}

impl FrameSink for BrokenPeer {
	fn send_frame(&mut self, _frame: Message) -> impl Future<Output = bool> + Send {
		self.attempts += 1;
		std::future::ready(false)
	}
}

#[tokio::test]
async fn a_refusal_that_cannot_be_sent_is_not_followed_by_a_close_frame() {
	let mut peer = BrokenPeer::default();
	refuse_within(&mut peer, "{}", REFUSAL_LIMIT).await;
	assert_eq!(peer.attempts, 1);
}
