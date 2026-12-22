//! Certificate Signing Request generation for ACME finalize (RFC 8555 §7.4).
//!
//! A fresh certificate key pair is generated per order; the CSR carries the
//! order's domains as SANs and is sent base64url-DER to the `finalize`
//! endpoint. The certificate private key is returned as PEM to persist
//! alongside the issued chain.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

/// Errors from CSR generation.
#[derive(Debug, thiserror::Error)]
pub enum CsrError {
	/// The CSR or its private key could not be produced. Carries the underlying
	/// message: an empty domain list, an ECDSA key-pair generation failure, or
	/// a `rcgen` X.509 build error.
	#[error("CSR generation failed: {0}")]
	Generate(String),
}

/// A generated CSR and its certificate private key.
pub struct Csr {
	/// DER-encoded PKCS#10 CSR, base64url (no padding) — ready for `finalize`.
	pub der_b64url: String,
	/// The certificate private key (PKCS#8 PEM) to persist with the chain.
	pub key_pem: String,
}

/// Generate a CSR covering `domains` (all are SANs), signed by a fresh ECDSA
/// key pair. The subject is empty: the names the CA validates are the SANs, and
/// `rcgen`'s default subject carries the common name `rcgen self signed cert`,
/// which Let's Encrypt refuses at `finalize` as an invalid identifier.
pub fn generate(domains: &[String]) -> Result<Csr, CsrError> {
	if domains.is_empty() {
		return Err(CsrError::Generate("no domains".into()));
	}
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
		.map_err(|e| CsrError::Generate(e.to_string()))?;
	let mut params = rcgen::CertificateParams::new(domains.to_vec())
		.map_err(|e| CsrError::Generate(e.to_string()))?;
	params.distinguished_name = rcgen::DistinguishedName::new();
	let request = params
		.serialize_request(&key)
		.map_err(|e| CsrError::Generate(e.to_string()))?;
	Ok(Csr {
		der_b64url: B64.encode(request.der()),
		key_pem: key.serialize_pem(),
	})
}

#[cfg(test)]
mod tests;
