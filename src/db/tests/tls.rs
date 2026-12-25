//! Tests for the TLS floor applied to the pool's connect options.

use super::*;

fn mode_after_floor(sslmode: &str, tls: DatabaseTls) -> PgSslMode {
	let url = format!("postgres://epistle@db.internal/epistle?sslmode={sslmode}");
	let opts = PgConnectOptions::from_str(&url).expect("a valid URL");
	apply_tls_floor(opts, tls).get_ssl_mode()
}

#[test]
fn require_keeps_verify_full() {
	let mode = mode_after_floor("verify-full", DatabaseTls::Require);
	assert!(matches!(mode, PgSslMode::VerifyFull), "{mode:?}");
}

#[test]
fn require_keeps_verify_ca() {
	let mode = mode_after_floor("verify-ca", DatabaseTls::Require);
	assert!(matches!(mode, PgSslMode::VerifyCa), "{mode:?}");
}

#[test]
fn require_raises_a_weaker_mode() {
	for sslmode in ["disable", "allow", "prefer", "require"] {
		let mode = mode_after_floor(sslmode, DatabaseTls::Require);
		assert!(matches!(mode, PgSslMode::Require), "{sslmode}: {mode:?}");
	}
}

#[test]
fn insecure_leaves_the_mode_alone() {
	let mode = mode_after_floor("disable", DatabaseTls::Insecure);
	assert!(matches!(mode, PgSslMode::Disable), "{mode:?}");
}
