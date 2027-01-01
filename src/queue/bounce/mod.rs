//! Delivery Status Notification (bounce) generation, RFC 3464.

use crate::clock;
use crate::queue::reply::parse_enhanced;
use crate::smtp::identification::SYSTEM_AUTO_SUBMITTED as SYSTEM;
use crate::smtp::session::AcceptedMessage;
use base64::Engine as _;

mod delivery_report;
mod explain;

pub use explain::RetryPlan;

/// Whether the report is a permanent failure or a transient-delay warning.
#[derive(Clone, Copy)]
enum Kind {
	/// Permanent failure: the message is returned and will not be retried.
	Failed,
	/// Delay warning: the message is still queued and delivery continues.
	Delayed,
}

/// One recipient in a delivery status report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRecipient {
	/// The recipient address.
	pub recipient: String,
	/// The remote SMTP reply (`550 5.1.1 ...`), or a local reason when no
	/// server answered.
	pub reason: String,
	/// The host whose reply `reason` is, when a server answered.
	pub remote: Option<String>,
	/// The message expired in the queue rather than being refused.
	pub expired: bool,
}

impl ReportRecipient {
	/// A recipient refused for `reason`, with no remote host to name.
	pub fn new(recipient: &str, reason: &str) -> Self {
		ReportRecipient {
			recipient: recipient.to_string(),
			reason: reason.to_string(),
			remote: None,
			expired: false,
		}
	}
}

/// Build a Delivery Status Notification for a permanently failed message,
/// every recipient failing for the same `reason`.
///
/// Produces an RFC 3464 `multipart/report; report-type=delivery-status`
/// message: a human-readable part, a machine-readable `message/delivery-status`
/// part (per-recipient status), and the original headers. The envelope uses the
/// null reverse-path so a failing DSN can never generate another (loop
/// prevention, RFC 5321 §4.5.5). Returns `None` when the original was itself a
/// bounce.
/// `auto_submitted` writes the `Auto-Submitted: auto-generated` field RFC
/// 3834 asks for on a machine-generated message; `false` leaves it out
/// (the `system_auto_submitted` switch).
/// `auto_response_suppress` independently controls `X-Auto-Response-Suppress`.
#[allow(clippy::too_many_arguments)]
pub fn build(
	hostname: &str,
	original_reverse_path: &str,
	failed_recipients: &[String],
	reason: &str,
	original_data: &[u8],
	now: std::time::SystemTime,
	auto_submitted: bool,
	auto_response_suppress: bool,
) -> Option<AcceptedMessage> {
	let recipients: Vec<ReportRecipient> = failed_recipients
		.iter()
		.map(|recipient| ReportRecipient::new(recipient, reason))
		.collect();
	build_failed(
		hostname,
		original_reverse_path,
		&recipients,
		original_data,
		now,
		auto_submitted,
		auto_response_suppress,
	)
}

/// Build one failure DSN for a message whose recipients failed each for its
/// own reason: every recipient gets its own `Status`, `Remote-MTA` and
/// `Diagnostic-Code`. See [`build`].
pub fn build_failed(
	hostname: &str,
	original_reverse_path: &str,
	recipients: &[ReportRecipient],
	original_data: &[u8],
	now: std::time::SystemTime,
	auto_submitted: bool,
	auto_response_suppress: bool,
) -> Option<AcceptedMessage> {
	build_report(
		Kind::Failed,
		hostname,
		original_reverse_path,
		recipients,
		None,
		original_data,
		now,
		auto_submitted,
		auto_response_suppress,
	)
}

/// Build a "delivery delayed" warning DSN (RFC 3464 `Action: delayed`) for the
/// recipients still pending. Unlike a bounce, the message stays queued; this
/// just informs the sender it is taking a while. Returns `None` when the
/// original was itself a bounce.
#[allow(clippy::too_many_arguments)]
pub fn build_delay_warning(
	hostname: &str,
	original_reverse_path: &str,
	recipients: &[ReportRecipient],
	retry: Option<&RetryPlan>,
	original_data: &[u8],
	now: std::time::SystemTime,
	auto_submitted: bool,
	auto_response_suppress: bool,
) -> Option<AcceptedMessage> {
	build_report(
		Kind::Delayed,
		hostname,
		original_reverse_path,
		recipients,
		retry,
		original_data,
		now,
		auto_submitted,
		auto_response_suppress,
	)
}

/// The per-recipient fields of the `message/delivery-status` part
/// (RFC 3464 §2.3).
fn recipient_fields(kind: Kind, recipient: &ReportRecipient, reason: &str) -> String {
	let (action, class) = match kind {
		Kind::Failed => ("failed", 5),
		Kind::Delayed => ("delayed", 4),
	};
	// The status class follows the action, not the reply: a recipient that
	// expired after a 4.2.2 has failed (5.2.2), and one being retried after a
	// 552 5.2.2 is delayed (4.2.2).
	let local = crate::queue::local_failure::parse(reason);
	// The reply of a relay follows the step it failed at.
	let reply = crate::queue::client::reply_of(reason);
	let enhanced = is_smtp_reply(reply)
		.then(|| reply.get(4..).unwrap_or_default().split(' ').next())
		.flatten()
		.and_then(parse_enhanced)
		.filter(|enhanced| reply.starts_with(&enhanced.class.to_string()))
		.or_else(|| local.map(|(enhanced, _)| enhanced));
	let status = match enhanced {
		Some(enhanced) => format!("{class}.{}.{}", enhanced.subject, enhanced.detail),
		None if recipient.expired => "5.4.7".to_string(),
		None => format!("{class}.0.0"),
	};
	let mut fields = format!(
		"Final-Recipient: {}\r\nAction: {action}\r\nStatus: {status}\r\n",
		final_recipient(&recipient.recipient)
	);
	// The delivery-status part is 7-bit: the remote host and the server's
	// reply keep their ASCII characters, and every other one becomes `?`.
	if let Some(remote) = &recipient.remote {
		fields.push_str(&format!(
			"Remote-MTA: dns; {}\r\n",
			ascii_only(&sanitize_reason(remote))
		));
	}
	// A server's reply is an SMTP diagnostic; a local reason that carries a
	// status of its own is this server's (RFC 3464 section 2.3.6 allows an
	// `X-` diagnostic type); any other local reason stays in the
	// human-readable part.
	if is_smtp_reply(reply) {
		fields.push_str(&format!("Diagnostic-Code: smtp; {}\r\n", ascii_only(reply)));
	} else if let Some((_, sentence)) = local {
		fields.push_str(&format!(
			"Diagnostic-Code: X-epistle; {}\r\n",
			ascii_only(sentence)
		));
	}
	fields.push_str("\r\n");
	fields
}

/// Whether `reason` starts with a three-digit SMTP reply code.
fn is_smtp_reply(reason: &str) -> bool {
	let bytes = reason.as_bytes();
	bytes.len() >= 3
		&& bytes[..3].iter().all(u8::is_ascii_digit)
		&& matches!(bytes[0], b'2'..=b'5')
		&& bytes.get(3).is_none_or(|b| *b == b' ')
}

#[allow(clippy::too_many_arguments)]
fn build_report(
	kind: Kind,
	hostname: &str,
	original_reverse_path: &str,
	recipients: &[ReportRecipient],
	retry: Option<&RetryPlan>,
	original_data: &[u8],
	now: std::time::SystemTime,
	auto_submitted: bool,
	auto_response_suppress: bool,
) -> Option<AcceptedMessage> {
	if original_reverse_path.is_empty() || delivery_report::is_delivery_report(original_data) {
		// Never bounce a bounce: the null reverse-path marks the ones this
		// server writes, and the content type marks the ones other hosts do.
		return None;
	}
	// The failed recipient is written into the `Final-Recipient` field and
	// into the human-readable part of the report. A value that is not an
	// address would open a header of its own there, so the report is
	// refused instead of written.
	if recipients
		.iter()
		.any(|recipient| !is_address(&recipient.recipient))
	{
		return None;
	}

	let date = clock::rfc5322(now);
	// The headers of the original are quoted verbatim, so a boundary the
	// sender could guess (the clock was the only input) would let a header
	// line of theirs open a part of the report.
	let boundary = format!("=_dsn_{}", uuid::Uuid::now_v7().simple());
	let (subject, intro, closing) = match kind {
		Kind::Failed => (
			"Undelivered Mail Returned to Sender",
			"Your message could not be delivered to the following recipients:",
			"The message will not be retried.",
		),
		Kind::Delayed => (
			"Delivery Status Notification (Delay)",
			"Your message is taking longer than expected to deliver to:",
			"No action is required: delivery will keep being retried.",
		),
	};

	let mut human_recipients = String::new();
	let mut per_recipient = String::new();
	for recipient in recipients {
		// The reason is the remote MTA's SMTP reply, attacker-influenced and
		// read with its line breaks intact. Sanitize before it reaches any
		// DSN header or body: a raw CR/LF would inject forged headers into
		// the bounce we send back to the (attacker-chosen) original sender
		// (header injection / DSN smuggling). Collapse all control
		// characters to spaces and cap the length.
		let reason = sanitize_reason(&recipient.reason);
		human_recipients.push_str(&format!("   {}\r\n", recipient.recipient));
		if !reason.is_empty() {
			human_recipients.push_str(&format!("      {reason}\r\n"));
		}
		if matches!(kind, Kind::Failed) && recipient.expired {
			human_recipients.push_str("      The time limit for delivering it ran out.\r\n");
		}
		let sentence = explain::sentence(&reason, matches!(kind, Kind::Delayed));
		human_recipients.push_str(&format!("      {sentence}\r\n"));
		per_recipient.push_str(&recipient_fields(kind, recipient, &reason));
	}

	// The sender is written into the `To:` header of the notice: one with a
	// control character or an angle bracket would open a header of its own.
	if original_reverse_path
		.chars()
		.any(|ch| ch.is_control() || ch == '<' || ch == '>')
	{
		return None;
	}
	let original_headers = original_header_block(original_data);
	let message_id = report_message_id(
		kind,
		hostname,
		original_reverse_path,
		recipients,
		&original_headers,
	);
	let schedule = retry.map(explain::schedule).unwrap_or_default();
	// The human-readable part is the whole text of the report. When any of it
	// is not ASCII (the remote reply), the part is sent base64 encoded, which
	// is 7-bit on the wire and needs no transfer-encoding negotiation.
	let text = format!(
		"This is the mail system at host {hostname}.\r\n\r\n{intro}\r\n\r\n{human_recipients}\r\n{closing}\r\n{schedule}\r\n"
	);
	let (transfer, text) = if text.is_ascii() {
		("", text)
	} else {
		("Content-Transfer-Encoding: base64\r\n", base64_lines(&text))
	};
	// The server writes this notice, so it is `auto-generated`: a DSN that
	// claims to be a reply invites an auto-responder to answer a bounce
	// (RFC 3834 section 5).
	let mut auto = if auto_submitted {
		format!("Auto-Submitted: {SYSTEM}\r\n")
	} else {
		String::new()
	};
	auto.push_str(crate::smtp::identification::auto_response_suppress(
		auto_response_suppress,
	));

	let body = format!(
		"From: Mail Delivery System <MAILER-DAEMON@{hostname}>\r\n\
To: <{original_reverse_path}>\r\n\
Subject: {subject}\r\n\
Date: {date}\r\n\
Message-ID: {message_id}\r\n\
{auto}\
MIME-Version: 1.0\r\n\
Content-Type: multipart/report; report-type=delivery-status;\r\n\
\tboundary=\"{boundary}\"\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
{transfer}\
\r\n\
{text}\
--{boundary}\r\n\
Content-Type: message/delivery-status\r\n\
\r\n\
Reporting-MTA: dns; {hostname}\r\n\
\r\n\
{per_recipient}\
--{boundary}\r\n\
Content-Type: message/rfc822-headers\r\n\
\r\n\
{original_headers}\r\n\
--{boundary}--\r\n",
	);

	Some(AcceptedMessage {
		reverse_path: String::new(),
		recipients: vec![original_reverse_path.to_string()],
		data: crate::util::header_block::frame_generated(body.into_bytes()),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	})
}

/// Whether `raw` is an address this server may write into a report. The
/// parser is the one the inbound path applies to every recipient.
fn is_address(raw: &str) -> bool {
	crate::util::address_reason::parse(raw).is_ok()
}

/// The `Final-Recipient` value (RFC 3464 section 2.3.2). An ASCII address is
/// written as it is. Any other address uses the `utf-8` type of RFC 6533
/// section 3, where every character outside printable ASCII and each of `\`,
/// `+` and `=` becomes `\x{HEX}`, so the field stays 7-bit.
fn final_recipient(address: &str) -> String {
	if address.is_ascii() {
		return format!("rfc822; {address}");
	}
	let mut escaped = String::with_capacity(address.len() * 2);
	for ch in address.chars() {
		if ('!'..='~').contains(&ch) && !matches!(ch, '\\' | '+' | '=') {
			escaped.push(ch);
		} else {
			escaped.push_str(&format!("\\x{{{:02X}}}", u32::from(ch)));
		}
	}
	format!("utf-8; {escaped}")
}

/// The `Message-ID` of a report (RFC 3464 section 2.1): 32 hex characters
/// derived from the kind, the sender, the original header block and the set of
/// recipients, so the same report built twice carries the same value. Nothing
/// of the input is shown in it.
fn report_message_id(
	kind: Kind,
	hostname: &str,
	original_reverse_path: &str,
	recipients: &[ReportRecipient],
	original_headers: &str,
) -> String {
	let mut addresses: Vec<&str> = recipients.iter().map(|r| r.recipient.as_str()).collect();
	addresses.sort_unstable();
	addresses.dedup();
	let kind = match kind {
		Kind::Failed => "failed",
		Kind::Delayed => "delayed",
	};
	let mut input = String::new();
	for part in [kind, original_reverse_path, original_headers]
		.into_iter()
		.chain(addresses)
	{
		input.push_str(part);
		input.push('\0');
	}
	let digest = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
	let hex: String = digest.as_ref()[..16]
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	format!("<{hex}@{hostname}>")
}

/// `text` with every non-ASCII character replaced by `?`, for the 7-bit
/// delivery-status part.
fn ascii_only(text: &str) -> String {
	text.chars()
		.map(|c| if c.is_ascii() { c } else { '?' })
		.collect()
}

/// `text` base64 encoded in lines of at most 76 characters, each ending in
/// CRLF (RFC 2045 section 6.8).
fn base64_lines(text: &str) -> String {
	let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
	let mut lines = String::new();
	for line in encoded.as_bytes().chunks(76) {
		// Base64 output is ASCII, so every chunk is valid UTF-8.
		lines.push_str(std::str::from_utf8(line).unwrap_or_default());
		lines.push_str("\r\n");
	}
	lines
}

/// Sanitize a remote MTA's reply for safe inclusion in a DSN. Every control
/// character (CR, LF, TAB, NUL, …) is replaced with a single space so it cannot
/// break out of a header line or inject new headers. The reply is otherwise
/// attacker-influenced text, so it is capped to bound the bounce size: at 512
/// characters, and at 900 bytes so that no line of the report passes the
/// 998-byte limit of RFC 5322. The byte cap never splits a character.
fn sanitize_reason(reason: &str) -> String {
	const MAX_REASON_LEN: usize = 512;
	const MAX_REASON_BYTES: usize = 900;
	let mut sanitized = String::new();
	for c in reason
		.chars()
		.map(|c| if c.is_control() { ' ' } else { c })
		.take(MAX_REASON_LEN)
	{
		if sanitized.len() + c.len_utf8() > MAX_REASON_BYTES {
			break;
		}
		sanitized.push(c);
	}
	sanitized
}

/// The header block of the original message (up to the first empty line),
/// capped so a huge message cannot inflate the bounce.
fn original_header_block(data: &[u8]) -> String {
	const MAX_HEADERS: usize = 4096;
	let end = data
		.windows(4)
		.position(|w| w == b"\r\n\r\n")
		.map(|position| position + 2)
		.unwrap_or(data.len());
	let block = &data[..end];
	// A cut falls on the end of a whole line, never between the two bytes of
	// a line ending.
	let block = match block.len() > MAX_HEADERS {
		true => {
			let cut = &block[..MAX_HEADERS];
			let whole = cut
				.iter()
				.rposition(|byte| *byte == b'\n')
				.map_or(0, |at| at + 1);
			&cut[..whole]
		}
		false => block,
	};
	String::from_utf8_lossy(block).to_string()
}

#[cfg(test)]
mod tests;
