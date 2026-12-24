use super::*;

/// `deliver` with TLS mandated, against a canned EHLO reply.
async fn deliver_mandating_tls(ehlo: &'static [u8]) -> Result<(), DeliveryError> {
	let canned: Vec<u8> = b"220 mx ready\r\n".iter().chain(ehlo).copied().collect();
	let canned: &'static [u8] = Vec::leak(canned);
	let stream = tokio::io::join(canned, tokio::io::sink());
	deliver(
		stream,
		"mx.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"body\r\n",
		true,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut None,
	)
	.await
}

/// Whether `result` is the refusal for a server that offers no STARTTLS
/// while TLS is mandated (the local failure `4.7.10`).
fn refused_for_no_starttls(result: &Result<(), DeliveryError>) -> bool {
	matches!(result, Err(DeliveryError::Transient(text)) if text.starts_with("4.7.10"))
}

#[tokio::test]
async fn a_starttls_keyword_in_lower_case_is_an_offer() {
	let result = deliver_mandating_tls(b"250-mx.example.org\r\n250 starttls\r\n").await;
	assert!(!refused_for_no_starttls(&result), "{result:?}");
}

#[tokio::test]
async fn a_starttls_keyword_in_mixed_case_is_an_offer() {
	let result =
		deliver_mandating_tls(b"250-mx.example.org\r\n250-StartTLS\r\n250 SIZE 0\r\n").await;
	assert!(!refused_for_no_starttls(&result), "{result:?}");
}

#[tokio::test]
async fn a_host_name_that_starts_with_the_keyword_is_not_an_offer() {
	let result = deliver_mandating_tls(b"250-starttls.example.org\r\n250 SIZE 0\r\n").await;
	assert!(refused_for_no_starttls(&result), "{result:?}");
}

#[tokio::test]
async fn the_probe_sees_a_lower_case_starttls_offer() {
	let canned: &[u8] = b"220 mx ready\r\n250 starttls\r\n";
	let stream = tokio::io::join(canned, tokio::io::sink());
	let mut steps = Vec::new();
	let result = probe(
		stream,
		"mx.example.org",
		"mail.sender.example",
		true,
		None,
		&mut steps,
	)
	.await;
	assert!(
		!matches!(&result, Err(DeliveryError::Permanent(text)) if text.contains("does not offer STARTTLS")),
		"{result:?}"
	);
}
