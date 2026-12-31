//! The handshake of a server that speaks TLS from the first byte.

use super::*;

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_the_handshake_is_given_up_on() {
	// The far end is kept open and never written to.
	let (client, _server) = tokio::io::duplex(64 * 1024);
	let mut trace = Trace {
		implicit_tls: true,
		..Trace::default()
	};
	let started = tokio::time::Instant::now();
	let result = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
		false,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut trace,
	)
	.await;
	assert_eq!(
		result,
		Err(DeliveryError::Transient(
			"timed out after 60s waiting for the TLS handshake".into()
		))
	);
	assert_eq!(started.elapsed(), crate::queue::timeouts::TLS_HANDSHAKE);
}
