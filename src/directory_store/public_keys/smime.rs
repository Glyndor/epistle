//! What is read of an S/MIME certificate.

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use super::{KeyError, push_address};
use crate::evidence::record::to_hex;

/// What was read of a certificate.
pub(super) struct Certificate {
	pub(super) fingerprint: String,
	pub(super) addresses: Vec<String>,
}

/// The DER of the one certificate in `text`.
pub(super) fn from_pem(text: &str) -> Result<Vec<u8>, KeyError> {
	if text.matches("-----BEGIN ").count() != 1 {
		return Err(KeyError::Invalid("more than one certificate"));
	}
	if !text.ends_with("-----END CERTIFICATE-----") {
		return Err(KeyError::Invalid("the certificate is cut short"));
	}
	CertificateDer::from_pem_slice(text.as_bytes())
		.map(|der| der.as_ref().to_vec())
		.map_err(|_| KeyError::Invalid("the certificate does not parse"))
}

/// Read `der` as exactly one certificate.
pub(super) fn read(der: &[u8]) -> Result<Certificate, KeyError> {
	let unreadable = || KeyError::Invalid("the certificate does not parse");
	let (rest, certificate) = X509Certificate::from_der(der).map_err(|_| unreadable())?;
	if !rest.is_empty() {
		return Err(KeyError::Invalid("data follows the certificate"));
	}
	let mut addresses = Vec::new();
	let names = certificate
		.subject_alternative_name()
		.map_err(|_| unreadable())?;
	for name in names.iter().flat_map(|san| &san.value.general_names) {
		if let GeneralName::RFC822Name(address) = name {
			push_address(&mut addresses, address)?;
		}
	}
	for attribute in certificate.subject().iter_email() {
		if let Ok(address) = attribute.as_str() {
			push_address(&mut addresses, address)?;
		}
	}
	let digest = ring::digest::digest(&ring::digest::SHA256, der);
	Ok(Certificate {
		fingerprint: to_hex(digest.as_ref()),
		addresses,
	})
}
