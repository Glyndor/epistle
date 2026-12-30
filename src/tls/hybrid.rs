//! The X25519MLKEM768 hybrid key exchange.
//!
//! The hybrid derives the session keys from X25519 and ML-KEM-768 together, so
//! traffic recorded today stays closed to whoever can later break X25519
//! alone. It is the only thing taken from the aws-lc-rs provider: cipher
//! suites, signature verification and key loading stay those of ring.

use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs, ring};

/// The ring provider with the hybrid offered ahead of ring's groups.
///
/// The classical groups stay, for peers without the hybrid and for TLS 1.2,
/// which cannot negotiate it. No purely post-quantum group is listed.
pub(crate) fn provider() -> CryptoProvider {
	CryptoProvider {
		kx_groups: vec![
			aws_lc_rs::kx_group::X25519MLKEM768,
			ring::kx_group::X25519,
			ring::kx_group::SECP256R1,
			ring::kx_group::SECP384R1,
		],
		..ring::default_provider()
	}
}

/// With `enabled`, install [`provider`] as the process default; without it,
/// leave the process as it is.
///
/// The default can be installed once per process, so a provider that is
/// already installed wins and a change of mind takes effect at restart.
pub(crate) fn install(enabled: bool) {
	if enabled {
		let _ = provider().install_default();
	}
}
