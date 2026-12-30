//! What an issued certificate must be before it replaces the pair in use.
//!
//! The authority answers an order with a chain of PEM certificates. The chain
//! is installed only when it is the certificate the order asked for: it holds
//! certificates and nothing else, every name the order named is on the leaf,
//! the leaf is valid at this moment, and each certificate is issued by the one
//! after it. The key is checked where the pair is loaded: the TLS acceptor
//! refuses a chain that does not belong to the key.

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use crate::acme::client::AcmeError;

const CERTIFICATE_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_END: &str = "-----END CERTIFICATE-----";

/// Refuse a chain that is not the certificate the order for `domains` asked
/// for, judged at `now` (epoch seconds).
pub(super) fn check_issued(chain: &str, domains: &[String], now: u64) -> Result<(), AcmeError> {
	check_only_certificates(chain)?;
	let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain.as_bytes())
		.collect::<Result<_, _>>()
		.map_err(|error| refuse(format!("the chain does not parse: {error}")))?;
	let parsed: Vec<X509Certificate<'_>> = certs
		.iter()
		.map(|der| X509Certificate::from_der(der.as_ref()).map(|(_, cert)| cert))
		.collect::<Result<_, _>>()
		.map_err(|_| refuse("a certificate of the chain does not parse".into()))?;
	let Some(leaf) = parsed.first() else {
		return Err(refuse("the chain is empty".into()));
	};

	let now = i64::try_from(now).unwrap_or(i64::MAX);
	let validity = leaf.validity();
	if validity.not_before.timestamp() > now {
		return Err(refuse("the certificate is not valid yet".into()));
	}
	if validity.not_after.timestamp() < now {
		return Err(refuse("the certificate has expired".into()));
	}

	let names: Vec<String> = leaf
		.subject_alternative_name()
		.ok()
		.flatten()
		.map(|san| {
			san.value
				.general_names
				.iter()
				.filter_map(|name| match name {
					GeneralName::DNSName(dns) => Some((*dns).to_string()),
					_ => None,
				})
				.collect()
		})
		.unwrap_or_default();
	for domain in domains {
		if !names.iter().any(|name| name.eq_ignore_ascii_case(domain)) {
			return Err(refuse(format!("the certificate does not cover {domain}")));
		}
	}

	// The name of the issuer is compared first, and the signature is then
	// checked with the public key of the certificate after it: a certificate
	// that names the right issuer but was signed with another key is not the
	// one it claims to be issued by.
	for pair in parsed.windows(2) {
		let (cert, issuer) = (&pair[0], &pair[1]);
		let linked = cert.issuer().as_raw() == issuer.subject().as_raw()
			&& cert.verify_signature(Some(issuer.public_key())).is_ok();
		if !linked {
			return Err(refuse(
				"a certificate of the chain is not issued by the one after it".into(),
			));
		}
	}
	Ok(())
}

/// Refuse anything in the chain text besides certificate blocks: a PEM reader
/// skips text between blocks, and that text would be installed as if it were
/// part of the chain.
fn check_only_certificates(chain: &str) -> Result<(), AcmeError> {
	let mut inside = false;
	for line in chain.lines().map(str::trim) {
		match (inside, line) {
			(false, CERTIFICATE_BEGIN) => inside = true,
			(false, "") => {}
			(false, _) => {
				return Err(refuse(
					"the chain holds text that is not a certificate".into(),
				));
			}
			(true, CERTIFICATE_END) => inside = false,
			(true, _) if line.starts_with("-----") => {
				return Err(refuse("a certificate block is not terminated".into()));
			}
			(true, _) => {}
		}
	}
	if inside {
		return Err(refuse("a certificate block is not terminated".into()));
	}
	Ok(())
}

/// The error for a chain that is refused: the reason, and nothing of the
/// chain itself.
fn refuse(reason: String) -> AcmeError {
	AcmeError::Protocol(format!("the issued certificate is refused: {reason}"))
}
