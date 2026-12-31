//! Handshakes between the hybrid provider and peers with and without the
//! hybrid. Each end is given its provider directly: the process default is
//! shared by the whole test binary and stays untouched.

use std::sync::Arc;

use tokio_rustls::rustls::crypto::{CryptoProvider, ring};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{
	ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
	SupportedProtocolVersion, version,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::tls::PROTOCOL_VERSIONS;
use crate::tls::hybrid::provider;

/// Complete a handshake in memory between the two providers and return the
/// protocol version and key exchange group both ends agree on.
async fn handshake(
	server: CryptoProvider,
	client: CryptoProvider,
	client_versions: &[&'static SupportedProtocolVersion],
) -> (ProtocolVersion, NamedGroup) {
	let certified = rcgen::generate_simple_self_signed(vec!["mail.example.org".to_string()])
		.expect("generate certificate");
	let cert = certified.cert.der().clone();
	let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).expect("key der");
	let mut roots = RootCertStore::empty();
	roots.add(cert.clone()).expect("trust anchor");

	let server_config = ServerConfig::builder_with_provider(Arc::new(server))
		.with_protocol_versions(PROTOCOL_VERSIONS)
		.expect("server versions")
		.with_no_client_auth()
		.with_single_cert(vec![cert], key)
		.expect("server config");
	let client_config = ClientConfig::builder_with_provider(Arc::new(client))
		.with_protocol_versions(client_versions)
		.expect("client versions")
		.with_root_certificates(roots)
		.with_no_client_auth();

	let (client_io, server_io) = tokio::io::duplex(16 * 1024);
	let acceptor = TlsAcceptor::from(Arc::new(server_config));
	let connector = TlsConnector::from(Arc::new(client_config));
	let name = ServerName::try_from("mail.example.org").expect("server name");
	let (accepted, connected) = tokio::join!(
		acceptor.accept(server_io),
		connector.connect(name, client_io)
	);
	let accepted = accepted.expect("accept");
	let connected = connected.expect("connect");

	let server_side = accepted.get_ref().1;
	let client_side = connected.get_ref().1;
	let group = server_side
		.negotiated_key_exchange_group()
		.expect("server group")
		.name();
	assert_eq!(
		client_side
			.negotiated_key_exchange_group()
			.map(|group| group.name()),
		Some(group)
	);
	let protocol = server_side.protocol_version().expect("protocol version");
	(protocol, group)
}

#[tokio::test]
async fn hybrid_peers_negotiate_the_hybrid() {
	assert_eq!(
		handshake(provider(), provider(), PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
	);
}

#[tokio::test]
async fn a_hybrid_client_reaches_a_ring_only_server() {
	assert_eq!(
		handshake(ring::default_provider(), provider(), PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::X25519)
	);
}

#[tokio::test]
async fn a_ring_only_client_reaches_a_hybrid_server() {
	assert_eq!(
		handshake(provider(), ring::default_provider(), PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::X25519)
	);
}

#[tokio::test]
async fn a_tls12_client_gets_a_classical_group() {
	assert_eq!(
		handshake(provider(), provider(), &[&version::TLS12]).await,
		(ProtocolVersion::TLSv1_2, NamedGroup::X25519)
	);
}

#[tokio::test]
async fn a_secp384r1_only_client_reaches_a_hybrid_server() {
	let client = CryptoProvider {
		kx_groups: vec![ring::kx_group::SECP384R1],
		..ring::default_provider()
	};
	assert_eq!(
		handshake(provider(), client, PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
	);
}

#[tokio::test]
async fn a_secp256r1_only_client_reaches_a_hybrid_server() {
	let client = CryptoProvider {
		kx_groups: vec![ring::kx_group::SECP256R1],
		..ring::default_provider()
	};
	assert_eq!(
		handshake(provider(), client, PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::secp256r1)
	);
}

#[tokio::test]
async fn an_x25519_only_client_reaches_a_hybrid_server() {
	let client = CryptoProvider {
		kx_groups: vec![ring::kx_group::X25519],
		..ring::default_provider()
	};
	assert_eq!(
		handshake(provider(), client, PROTOCOL_VERSIONS).await,
		(ProtocolVersion::TLSv1_3, NamedGroup::X25519)
	);
}

#[test]
fn the_hybrid_comes_first_and_ring_groups_follow() {
	let names: Vec<NamedGroup> = provider()
		.kx_groups
		.iter()
		.map(|group| group.name())
		.collect();
	let expected: Vec<NamedGroup> = std::iter::once(NamedGroup::X25519MLKEM768)
		.chain(
			ring::default_provider()
				.kx_groups
				.iter()
				.map(|group| group.name()),
		)
		.collect();
	assert_eq!(names, expected);
}
