//! The part of a session that comes before `MAIL FROM`. A relay that fails
//! there has said nothing about the message: it refused the server or its
//! account, and the reason says at which step.

use super::{Conn, DeliveryError};
use crate::queue::reply::parse_enhanced;
use crate::queue::timeouts::Phase;

/// A step of a session before the mail transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
	/// Waiting for the greeting.
	Greeting,
	/// The TLS handshake of a server that speaks it from the first byte.
	Tls,
	/// `EHLO`, before and after STARTTLS.
	Ehlo,
	/// STARTTLS and what requires it.
	StartTls,
	/// `AUTH`.
	Auth,
}

impl Step {
	const ALL: [Step; 5] = [
		Step::Greeting,
		Step::Tls,
		Step::Ehlo,
		Step::StartTls,
		Step::Auth,
	];

	/// How the reason of a relay that failed at this step starts.
	fn prefix(self) -> &'static str {
		match self {
			Step::Greeting => "relay greeting failed: ",
			Step::Tls => "relay TLS failed: ",
			Step::Ehlo => "relay EHLO failed: ",
			Step::StartTls => "relay STARTTLS failed: ",
			Step::Auth => "relay authentication failed: ",
		}
	}

	/// What a failure of a relay at this step means for the recipients:
	/// they are retried, whatever the code of the reply, and the reason
	/// names the step. A failure of this side of the conversation keeps its
	/// own wording, which starts with its enhanced status.
	pub(crate) fn temporary(self, error: DeliveryError) -> DeliveryError {
		let (DeliveryError::Transient(reason) | DeliveryError::Permanent(reason)) = error;
		if crate::queue::local_failure::parse(&reason).is_some() {
			return DeliveryError::Transient(reason);
		}
		DeliveryError::Transient(format!("{}{reason}", self.prefix()))
	}
}

/// The server's reply inside a reason that names a relay step, else the
/// reason itself.
pub fn reply_of(reason: &str) -> &str {
	Step::ALL
		.iter()
		.find_map(|step| reason.strip_prefix(step.prefix()))
		.unwrap_or(reason)
}

/// Whether `error` carries a reply of the server, as opposed to a broken or
/// silent connection.
pub(crate) fn replied(error: &DeliveryError) -> bool {
	let (DeliveryError::Transient(reason) | DeliveryError::Permanent(reason)) = error;
	reason.starts_with(|first: char| first.is_ascii_digit())
}

/// `AUTH PLAIN` on `conn` for a delivery.
pub(super) async fn authenticate(
	conn: &mut Conn,
	username: &str,
	password: &str,
) -> Result<(), DeliveryError> {
	match send_auth(conn, &plain_token(username, password)).await? {
		(235, _) => Ok(()),
		(code, raw) => Err(codes_only(code, &raw)),
	}
}

/// The `AUTH PLAIN` argument of these credentials.
pub(super) fn plain_token(username: &str, password: &str) -> String {
	use base64::Engine;
	base64::engine::general_purpose::STANDARD.encode(format!("\0{username}\0{password}"))
}

/// Send `AUTH PLAIN token` and give the reply as received.
pub(super) async fn send_auth(
	conn: &mut Conn,
	token: &str,
) -> Result<(u16, String), DeliveryError> {
	conn.send(&format!("AUTH PLAIN {token}"), Phase::Command)
		.await?;
	// A line that is no reply is left unquoted here.
	conn.reply(Phase::Command)
		.await
		.map_err(|error| match error {
			DeliveryError::Transient(reason) if reason.starts_with("malformed reply") => {
				DeliveryError::Transient("malformed reply to AUTH".into())
			}
			error => error,
		})
}

/// The error of the reply `raw` to a refused `AUTH` of a delivery: its code
/// and enhanced status, never its text. A server may repeat what it was sent,
/// in any layout, and the reason is stored, logged and returned to the
/// sender.
pub(super) fn codes_only(code: u16, raw: &str) -> DeliveryError {
	let codes = |reason: String| {
		let mut words = reason.split(' ');
		let code = words.next().unwrap_or_default();
		match words.next().filter(|word| parse_enhanced(word).is_some()) {
			Some(enhanced) => format!("{code} {enhanced}"),
			None => code.to_string(),
		}
	};
	match DeliveryError::from_reply(code, raw) {
		DeliveryError::Transient(reason) => DeliveryError::Transient(codes(reason)),
		DeliveryError::Permanent(reason) => DeliveryError::Permanent(codes(reason)),
	}
}
