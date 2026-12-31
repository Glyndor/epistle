use super::*;

/// The SMIMEA value is matched by its RDATA: the delete names one record
/// of the set, so the server removes that record and keeps the others of
/// the same owner (RFC 2136 §2.5.4).
const SMIMEA_VALUE: &str = "3 1 1 abababababababababababababababababababababababababababababababab";

fn smimea(value: &str) -> DnsRecord {
	DnsRecord::new(
		"_443._tcp.www.example.org",
		RecordKind::Other("SMIMEA".to_string()),
		value.to_string(),
		3600,
	)
}

/// `publish --undo` of one SMIMEA value sends a single class NONE update.
/// A class ANY delete would remove every SMIMEA at the owner.
#[tokio::test]
async fn smimea_delete_exact_sends_one_class_none_record_with_that_value() {
	let (endpoint, captured) = spawn_server(|_| ServerReply::NoError {
		verify_signer: make_signing_pair(),
	})
	.await;
	let provider = provider_with_endpoint(endpoint);
	provider
		.delete_exact(ZONE, smimea(SMIMEA_VALUE))
		.await
		.expect("delete_exact");

	let wire = wait_for_wire(&captured).await;
	let msg = Message::from_vec(&wire).expect("parse UPDATE");
	assert_eq!(msg.authorities.len(), 1, "one record of the set is removed");
	assert_eq!(
		msg.authorities[0].dns_class,
		DNSClass::NONE,
		"a value delete is class NONE, not the class ANY RRset delete"
	);
}

/// Without a value nothing can be matched, so nothing is sent.
#[tokio::test]
async fn smimea_delete_exact_without_a_value_is_refused_before_any_update() {
	let (endpoint, captured) = spawn_server(|_| ServerReply::NoError {
		verify_signer: make_signing_pair(),
	})
	.await;
	let provider = provider_with_endpoint(endpoint);
	let refused = provider.delete_exact(ZONE, smimea("")).await;
	assert!(matches!(refused, Err(ProviderError::Unsupported)));
	assert!(captured.lock().unwrap().is_empty(), "no UPDATE was sent");
}
