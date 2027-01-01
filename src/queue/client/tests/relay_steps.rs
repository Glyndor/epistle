//! The step a conversation reports when it fails before `MAIL FROM`.

use super::*;
use crate::queue::client::replied;

/// Run a conversation against canned replies, with AUTH when `auth` is given.
async fn attempt(canned: &'static [u8], auth: Option<(&str, &str)>) -> (DeliveryError, Trace) {
	let stream = tokio::io::join(canned, tokio::io::sink());
	let mut trace = Trace::default();
	let error = deliver_each(
		stream,
		"mx.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"body\r\n",
		false,
		false,
		auth,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut trace,
	)
	.await
	.expect_err("the conversation fails");
	(error, trace)
}

#[tokio::test]
async fn each_step_before_mail_is_named_and_made_temporary() {
	for (canned, auth, step, reason) in [
		(
			b"554 5.3.2 go away\r\n".as_slice(),
			None,
			Step::Greeting,
			"relay greeting failed: 554 5.3.2 go away",
		),
		(
			b"220 mx\r\n550 5.5.0 not you\r\n".as_slice(),
			None,
			Step::Ehlo,
			"relay EHLO failed: 550 5.5.0 not you",
		),
		(
			b"220 mx\r\n250 mx.example.org\r\n".as_slice(),
			Some(("user", "pass")),
			Step::StartTls,
			"relay STARTTLS failed: relay AUTH requested but smarthost offered no STARTTLS",
		),
	] {
		let (error, trace) = attempt(canned, auth).await;
		assert_eq!(trace.step, Some(step));
		let temporary = step.temporary(error);
		assert_eq!(temporary, DeliveryError::Transient(reason.into()));
	}
}

#[tokio::test]
async fn a_refused_mail_command_belongs_to_no_step() {
	let (error, trace) = attempt(
		b"220 mx\r\n250 mx.example.org\r\n550 5.7.1 sender refused\r\n",
		None,
	)
	.await;
	assert_eq!(trace.step, None);
	assert!(replied(&error));
	assert!(matches!(error, DeliveryError::Permanent(_)), "{error:?}");
}

#[test]
fn the_reply_is_read_past_the_step() {
	assert_eq!(
		reply_of("relay authentication failed: 454 4.7.0 later"),
		"454 4.7.0 later"
	);
	assert_eq!(reply_of("421 4.7.0 slow down"), "421 4.7.0 slow down");
	assert!(crate::queue::backoff::throttled(
		"relay greeting failed: 421 4.7.0 slow down"
	));
}

#[test]
fn a_refused_auth_is_reported_by_its_codes_alone() {
	for (raw, codes) in [
		("535 5.7.8 rejected AG1haWxlcgBwYXNz\r\n", "535 5.7.8"),
		("535-5.7.8 AG1haWxl\r\n535 5.7.8 cgBwYXNz\r\n", "535 5.7.8"),
		("535 5.7.8 password PASS rejected\r\n", "535 5.7.8"),
		("535 5.7.8 rejected p a s s\r\n", "535 5.7.8"),
		("535 cGFzcw== is wrong\r\n", "535"),
		("535 5.7.8 authentication failed\r\n", "535 5.7.8"),
	] {
		let error = crate::queue::client::step::codes_only(535, raw);
		assert_eq!(
			Step::Auth.temporary(error),
			DeliveryError::Transient(format!("relay authentication failed: {codes}")),
			"{raw}"
		);
	}
}
