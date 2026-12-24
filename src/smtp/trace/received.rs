//! The `Received:` trace header: how it is written, and how many of them a
//! message may already carry before it is treated as a loop.

use std::net::IpAddr;

/// The maximum number of `Received:` trace headers tolerated on inbound mail
/// before it is treated as a loop (RFC 5321 section 6.3).
pub(crate) const RECEIVED_HOP_LIMIT: usize = 100;

/// Count the `Received:` header fields already present in a raw message,
/// scanning only the header block (up to the first blank line). Folded
/// continuation lines do not start a new header, so they are not counted.
pub(crate) fn received_hop_count(data: &[u8]) -> usize {
	let header_end = data
		.windows(4)
		.position(|w| w == b"\r\n\r\n")
		.map(|p| p + 2)
		.unwrap_or(data.len());
	let block = String::from_utf8_lossy(&data[..header_end]);
	block
		.split_inclusive('\n')
		.filter(|line| {
			// A line that starts with whitespace continues the field before it.
			if matches!(line.as_bytes().first(), Some(b' ' | b'\t')) {
				return false;
			}
			super::field::split_field(line.as_bytes())
				.is_some_and(|(name, _)| super::field::same_name(name, b"received"))
		})
		.count()
}

/// Build the RFC 5321 section 4.4 trace header prepended to accepted mail.
pub(crate) fn received_header(
	helo: Option<&str>,
	peer: Option<IpAddr>,
	hostname: &str,
	transport: &Transport,
	now: std::time::SystemTime,
) -> String {
	let client = helo.unwrap_or("unknown");
	let peer = match peer {
		Some(ip) => format!("[{ip}]"),
		None => "[unknown]".to_string(),
	};
	let protocol = received_protocol(transport);
	format!(
		"Received: from {client} ({peer})\r\n\tby {hostname} with {protocol};\r\n\t{}\r\n",
		crate::clock::rfc5322(now)
	)
}

/// Transport details used to choose the `Received:` protocol keyword.
pub(crate) struct Transport {
	pub esmtp: bool,
	pub tls: bool,
	pub auth: bool,
	pub smtputf8: bool,
}

/// The `with` protocol keyword for the trace header, per RFC 3848 and
/// RFC 6531 section 4.3.
/// Plain HELO is `SMTP`; EHLO is `ESMTP`, gaining an `S` over TLS and an
/// `A` once authenticated (`ESMTPS`, `ESMTPA`, `ESMTPSA`). SMTPUTF8 EHLO
/// uses the corresponding `UTF8SMTP` protocol names.
pub(crate) fn received_protocol(transport: &Transport) -> &'static str {
	if !transport.esmtp {
		return "SMTP";
	}
	match (transport.smtputf8, transport.tls, transport.auth) {
		(true, true, true) => "UTF8SMTPSA",
		(true, true, false) => "UTF8SMTPS",
		(true, false, true) => "UTF8SMTPA",
		(true, false, false) => "UTF8SMTP",
		(false, true, true) => "ESMTPSA",
		(false, true, false) => "ESMTPS",
		(false, false, true) => "ESMTPA",
		(false, false, false) => "ESMTP",
	}
}
