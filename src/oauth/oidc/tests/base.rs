//! Tests for OIDC JWKS parsing and JWK→key conversion. Keys are generated with
//! ring so nothing touches the network.

use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

/// Build a JWKS JSON document with one EC P-256 key from a ring public point.
fn ec_jwks(public_point: &[u8], kid: &str) -> String {
	// Uncompressed point: 0x04 ‖ x(32) ‖ y(32).
	let x = B64URL.encode(&public_point[1..33]);
	let y = B64URL.encode(&public_point[33..65]);
	format!(
		r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{kid}","alg":"ES256","x":"{x}","y":"{y}"}}]}}"#
	)
}

#[test]
fn parses_ec_key_into_uncompressed_point() {
	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
	let pair =
		EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
	let point = pair.public_key().as_ref();

	let jwks = ec_jwks(point, "ec-1");
	let keys = parse_jwks(&jwks, Algorithm::Es256).expect("parse");
	assert_eq!(keys.len(), 1);
	assert_eq!(keys[0].kid, "ec-1");
	assert_eq!(keys[0].algorithm, Algorithm::Es256);
	// The converted key is exactly the ring uncompressed point.
	assert_eq!(keys[0].key, point);
}

#[test]
fn parses_rsa_key_into_pkcs1_der() {
	// A small but well-formed RSA JWK (n with the high bit set to exercise the
	// leading-zero rule). e = 65537 (AQAB).
	let n_bytes = vec![0xff; 256];
	let n = B64URL.encode(&n_bytes);
	let jwks = format!(r#"{{"keys":[{{"kty":"RSA","kid":"rsa-1","n":"{n}","e":"AQAB"}}]}}"#);
	let keys = parse_jwks(&jwks, Algorithm::Rs256).expect("parse");
	assert_eq!(keys.len(), 1);
	assert_eq!(keys[0].algorithm, Algorithm::Rs256);
	// DER: SEQUENCE { INTEGER 0x00‖n (257 bytes), INTEGER 0x010001 }.
	let der = &keys[0].key;
	assert_eq!(der[0], 0x30, "SEQUENCE tag");
	// First INTEGER content is 0x00 (sign byte) + 256 bytes of 0xff.
	let int_start = der.iter().position(|&b| b == 0x02).unwrap();
	assert_eq!(der[int_start], 0x02, "INTEGER tag");
	assert_eq!(der[int_start + 1], 0x82, "long-form length, 2 bytes");
	assert_eq!(
		u16::from_be_bytes([der[int_start + 2], der[int_start + 3]]),
		257
	);
	assert_eq!(der[int_start + 4], 0x00, "leading sign byte");
}

#[test]
fn parses_both_rsa_and_ec_in_one_jwks() {
	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
	let pair =
		EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
	let point = pair.public_key().as_ref();
	let x = B64URL.encode(&point[1..33]);
	let y = B64URL.encode(&point[33..65]);
	let jwks = format!(
		r#"{{"keys":[
		{{"kty":"RSA","kid":"r","n":"{}","e":"AQAB"}},
		{{"kty":"EC","crv":"P-256","kid":"e","alg":"ES256","x":"{x}","y":"{y}"}}
		]}}"#,
		B64URL.encode([0x80u8; 256])
	);
	let keys = parse_jwks(&jwks, Algorithm::Rs256).expect("parse");
	assert_eq!(keys.len(), 2);
	assert!(
		keys.iter()
			.any(|k| k.kid == "r" && k.algorithm == Algorithm::Rs256)
	);
	assert!(
		keys.iter()
			.any(|k| k.kid == "e" && k.algorithm == Algorithm::Es256)
	);
}

#[test]
fn skips_enc_use_and_unsupported_kinds() {
	let jwks = r#"{"keys":[
		{"kty":"RSA","kid":"enc","use":"enc","n":"AAAA","e":"AQAB"},
		{"kty":"oct","kid":"sym","k":"AAAA"},
		{"kty":"EC","crv":"P-384","kid":"p384","x":"AAAA","y":"AAAA"}
	]}"#;
	// Nothing usable remains.
	assert_eq!(parse_jwks(jwks, Algorithm::Rs256), Err(OidcError::NoKeys));
}

#[test]
fn empty_jwks_is_no_keys() {
	assert_eq!(
		parse_jwks(r#"{"keys":[]}"#, Algorithm::Rs256),
		Err(OidcError::NoKeys)
	);
}

#[test]
fn malformed_json_is_bad_json() {
	assert!(matches!(
		parse_jwks("not json", Algorithm::Rs256),
		Err(OidcError::BadJson(_))
	));
}

#[test]
fn converted_ec_key_verifies_a_signed_token() {
	// End-to-end: a ring-signed ES256 token verifies against the key bytes
	// produced by parse_jwks (proving the JWK→point conversion is ring-usable).
	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
	let pair =
		EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
	let jwks = ec_jwks(pair.public_key().as_ref(), "k");
	let keys = parse_jwks(&jwks, Algorithm::Es256).expect("parse");

	let header = B64URL.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
	let payload = B64URL.encode(br#"{"iss":"i","aud":"a","exp":2000}"#);
	let input = format!("{header}.{payload}");
	let sig = pair.sign(&rng, input.as_bytes()).unwrap();
	let token = format!("{input}.{}", B64URL.encode(sig.as_ref()));

	let validation = crate::jwt::Validation {
		now: 1000,
		issuer: Some("i"),
		audience: Some("a"),
	};
	assert!(crate::jwt::validate(&token, Algorithm::Es256, &keys[0].key, &validation).is_ok());
}

#[test]
fn endpoints_must_be_https() {
	assert_eq!(
		parse_endpoint("http://idp.example/.well-known/openid-configuration"),
		Err(OidcError::InsecureUrl)
	);
	assert_eq!(
		parse_endpoint("https://idp.example/.well-known/openid-configuration")
			.map(|url| url.to_string()),
		Ok("https://idp.example/.well-known/openid-configuration".to_string())
	);
	assert!(matches!(
		parse_endpoint("idp.example/jwks"),
		Err(OidcError::Network(_))
	));
}

/// The `is_internal` predicate is the gatekeeper for the jwks-scope rule. Each
/// of these cases pins one of the four ranges the rule cares about, plus the
/// IPv4-mapped IPv6 trick that hides a v4 internal address behind a v6 prefix.
#[test]
fn is_internal_classifies_address_ranges() {
	use std::net::{Ipv4Addr, Ipv6Addr};

	let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
	let v6 = |s: &str| IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());
	let v4_mapped = |a, b, c, d| {
		IpAddr::V6(
			format!("::ffff:{a}.{b}.{c}.{d}")
				.parse::<Ipv6Addr>()
				.unwrap(),
		)
	};

	// Public IPv4: 8.8.8.8 (Google DNS), 1.1.1.1.
	assert!(!is_internal(v4(8, 8, 8, 8)));
	assert!(!is_internal(v4(1, 1, 1, 1)));

	// Private IPv4 (RFC 1918): 10/8, 172.16/12, 192.168/16.
	assert!(is_internal(v4(10, 0, 0, 1)));
	assert!(is_internal(v4(172, 16, 0, 1)));
	assert!(is_internal(v4(192, 168, 1, 1)));

	// Loopback, link-local, unspecified.
	assert!(is_internal(v4(127, 0, 0, 1)));
	assert!(is_internal(v4(169, 254, 169, 254)));
	assert!(is_internal(v4(0, 0, 0, 0)));
	// Shared (CGNAT), multicast and broadcast.
	assert!(is_internal(v4(100, 100, 100, 200)));
	assert!(is_internal(v4(100, 64, 0, 1)));
	assert!(is_internal(v4(224, 0, 0, 1)));
	assert!(is_internal(v4(255, 255, 255, 255)));

	// Public IPv6.
	assert!(!is_internal(v6("2001:4860:4860::8888")));
	assert!(!is_internal(v6("2606:4700:4700::1111")));
	// IPv6 forms that carry an internal IPv4 payload: NAT64, IPv4-compatible,
	// 6to4.
	assert!(is_internal(v6("64:ff9b::7f00:1")));
	assert!(is_internal(v6("::7f00:1")));
	assert!(is_internal(v6("2002:0a00:1::1")));
	// IPv6 internal: loopback, unspecified, unique-local (RFC 4193),
	// link-local.
	assert!(is_internal(v6("::1")));
	assert!(is_internal(v6("::")));
	assert!(is_internal(v6("fc00::1")));
	assert!(is_internal(v6("fe80::1")));
	assert!(is_internal(v6("fd00::1")));

	// IPv4-mapped IPv6 carrying a v4 internal address is still internal: a v6
	// URL must not be able to sneak past the v4 check by using the mapped
	// prefix.
	assert!(is_internal(v4_mapped(10, 0, 0, 1)));
	assert!(is_internal(v4_mapped(127, 0, 0, 1)));
	assert!(is_internal(v4_mapped(169, 254, 169, 254)));
	// ...but not when it carries a public address.
	assert!(!is_internal(v4_mapped(8, 8, 8, 8)));
}

/// The scenarios the rule was written for, expressed against the pure decision
/// so the tests do not depend on DNS resolving. Second argument is
/// `allow_private_jwks`: without it an internal `jwks_uri` is refused, with it
/// every set is accepted.
#[test]
fn jwks_uri_allowed_matches_the_rule() {
	use std::net::Ipv4Addr;

	let public = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
	let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
	let cloud_meta = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

	// jwks_uri public: passes with or without the opt-in.
	assert!(jwks_uri_allowed(&[public], false));
	assert!(jwks_uri_allowed(&[public], true));
	assert!(jwks_uri_allowed(&[public, public], false));

	// jwks_uri private, opt-in off: rejected. This is the pivot the rule was
	// written for.
	assert!(!jwks_uri_allowed(&[private], false));
	assert!(!jwks_uri_allowed(&[cloud_meta], false));
	assert!(!jwks_uri_allowed(&[private, public], false));

	// With allow_private_jwks = true, every private set passes. The opt-in is
	// the gate; the network does not second-guess.
	assert!(jwks_uri_allowed(&[private], true));
	assert!(jwks_uri_allowed(&[cloud_meta], true));
	assert!(jwks_uri_allowed(&[private, public], true));
}

/// IPv4-mapped IPv6 to a private range is refused without the opt-in: the
/// mapped form is unwrapped before the check.
#[test]
fn jwks_uri_allowed_rejects_ipv4_mapped_ipv6_to_private() {
	use std::net::Ipv6Addr;

	let mapped_private = IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap());
	let mapped_public = IpAddr::V6("::ffff:8.8.8.8".parse::<Ipv6Addr>().unwrap());

	// The mapped form is judged by its IPv4 payload: refused without the
	// opt-in, accepted when the payload is public or the opt-in is set.
	assert!(!jwks_uri_allowed(&[mapped_private], false));
	assert!(jwks_uri_allowed(&[mapped_public], false));
	assert!(jwks_uri_allowed(&[mapped_private], true));
}

/// The error variant carries the resolved internal address(es) in its
/// Display, so an operator reading a startup log sees what the IdP tried to
/// pivot to. The message names the rule so an operator who never set the
/// opt-in still understands why a fresh deployment refused to start.
#[test]
fn jwks_uri_off_scope_error_mentions_the_resolved_address() {
	let err = OidcError::JwksUriOffScope("169.254.169.254".to_string());
	let rendered = format!("{err}");
	assert!(
		rendered.contains("169.254.169.254"),
		"error must name the offending address, got: {rendered}"
	);
	assert!(
		rendered.contains("not a global address"),
		"error must explain the rule it tripped, got: {rendered}"
	);
}

#[test]
fn jwks_uri_allowed_refuses_any_internal_address_without_the_opt_in() {
	use std::net::{IpAddr, Ipv4Addr};
	let lan: IpAddr = Ipv4Addr::new(192, 168, 1, 5).into();
	let metadata: IpAddr = Ipv4Addr::new(169, 254, 169, 254).into();
	assert!(
		!super::jwks_uri_allowed(&[lan, metadata], false),
		"a jwks set with any internal address must be refused without the opt-in"
	);
	// With the opt-in set, every internal address is admitted.
	assert!(super::jwks_uri_allowed(&[lan, metadata], true));
}

/// An IPv6 address that carries a private IPv4 (NAT64, 6to4, IPv4-compatible)
/// is judged by the IPv4 it carries, so it is refused without the opt-in.
#[test]
fn jwks_uri_allowed_refuses_ipv6_forms_that_carry_a_private_ipv4() {
	use std::net::Ipv6Addr;
	for form in ["64:ff9b::10.0.0.1", "2002:0a00:0001::1", "::10.0.0.1"] {
		let ip = IpAddr::V6(form.parse::<Ipv6Addr>().unwrap());
		assert!(
			!super::jwks_uri_allowed(&[ip], false),
			"{form} must be refused without the opt-in"
		);
		assert!(
			super::jwks_uri_allowed(&[ip], true),
			"{form} must pass with the opt-in"
		);
	}
}

/// `ensure_jwks_uri_in_scope` is the integration of the pure policy above
/// with DNS resolution. Tests pin the resolution with a stub [`NameResolver`]
/// so the screen can be exercised without a real DNS lookup.
#[cfg(test)]
mod screen_with_resolver_stub {
	use std::collections::HashMap;
	use std::net::IpAddr;
	use std::sync::Arc;

	use crate::net::HttpsUrl;

	use super::{NameResolver, OidcError};

	/// Hand a hand-rolled map from host name to addresses; missing entries
	/// are reported as a network error so a typo in the JWKS host also
	/// surfaces here without needing a real DNS server.
	#[derive(Default)]
	struct StubResolver {
		by_host: HashMap<String, Vec<IpAddr>>,
	}

	impl NameResolver for StubResolver {
		fn lookup(&self, name: &str) -> Result<Vec<IpAddr>, OidcError> {
			match self.by_host.get(name) {
				Some(addrs) => Ok(addrs.clone()),
				None => Err(OidcError::Network(format!("DNS resolution for {name}"))),
			}
		}
	}

	fn stub(entries: &[(&str, &str)]) -> Arc<StubResolver> {
		let mut stub = StubResolver::default();
		for (host, ip) in entries {
			stub.by_host
				.insert(host.to_string(), vec![ip.parse::<IpAddr>().expect("ip")]);
		}
		Arc::new(stub)
	}

	fn jwks_url(host: &str) -> HttpsUrl {
		HttpsUrl::parse(&format!("https://{host}/jwks.json")).expect("https jwks URL")
	}

	#[tokio::test]
	async fn private_jwks_uri_is_refused_without_opt_in() {
		let resolver = stub(&[("keys.idp.example", "10.0.0.5")]);
		let err = super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("keys.idp.example"),
			false,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect_err("default policy must refuse a private jwks_uri");
		match err {
			OidcError::JwksUriOffScope(address) => {
				assert!(
					address.contains("10.0.0.5"),
					"error must name the offending address: {address}"
				)
			}
			other => panic!("expected JwksUriOffScope, got {other:?}"),
		}
	}

	#[tokio::test]
	async fn refusal_names_the_address_and_the_option_that_allows_it() {
		let resolver = stub(&[("keys.idp.example", "10.0.0.5")]);
		let err = super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("keys.idp.example"),
			false,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect_err("default policy must refuse a private jwks_uri");
		let rendered = format!("{err}");
		assert!(
			rendered.contains("10.0.0.5"),
			"error must name the offending address, got: {rendered}"
		);
		assert!(
			rendered.contains("not a global address"),
			"error must say what is wrong, got: {rendered}"
		);
		assert!(
			rendered.contains("allow_private_jwks = true"),
			"error must name the option that allows it, got: {rendered}"
		);
		assert!(
			!rendered.contains("discovery host"),
			"error must not describe the removed exception, got: {rendered}"
		);
	}

	#[tokio::test]
	async fn private_jwks_uri_is_accepted_with_opt_in() {
		let resolver = stub(&[("keys.idp.example", "10.0.0.5")]);
		super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("keys.idp.example"),
			true,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect("explicit opt-in admits a private jwks_uri");
	}

	#[tokio::test]
	async fn public_jwks_uri_is_unaffected_by_the_opt_in() {
		let resolver = stub(&[("keys.idp.example", "1.1.1.1")]);
		for allow in [false, true] {
			super::super::super::ensure_jwks_uri_in_scope_for_test(
				&jwks_url("keys.idp.example"),
				allow,
				&*resolver as &dyn NameResolver,
			)
			.await
			.expect("public jwks_uri passes with or without the opt-in");
		}
	}

	/// The discovery host and the JWKS host both resolve to one private address.
	/// The discovery host does not make it public: refused without the opt-in.
	#[tokio::test]
	async fn a_private_address_shared_with_the_discovery_host_is_refused_without_opt_in() {
		let resolver = stub(&[
			("idp.example", "10.0.0.5"),
			("keys.idp.example", "10.0.0.5"),
		]);
		let err = super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("keys.idp.example"),
			false,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect_err("a shared private address must be refused without the opt-in");
		assert!(matches!(err, OidcError::JwksUriOffScope(_)), "{err:?}");
	}

	/// The JWKS URL is on the discovery host itself and that host is private:
	/// refused without the opt-in.
	#[tokio::test]
	async fn a_jwks_uri_on_a_private_discovery_host_is_refused_without_opt_in() {
		let resolver = stub(&[("idp.example", "10.0.0.5")]);
		let err = super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("idp.example"),
			false,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect_err("a private jwks_uri on the discovery host must be refused");
		assert!(matches!(err, OidcError::JwksUriOffScope(_)), "{err:?}");
	}

	#[tokio::test]
	async fn a_private_address_shared_with_the_discovery_host_is_accepted_with_opt_in() {
		let resolver = stub(&[
			("idp.example", "10.0.0.5"),
			("keys.idp.example", "10.0.0.5"),
		]);
		super::super::super::ensure_jwks_uri_in_scope_for_test(
			&jwks_url("keys.idp.example"),
			true,
			&*resolver as &dyn NameResolver,
		)
		.await
		.expect("explicit opt-in admits the shared private address");
	}
}
