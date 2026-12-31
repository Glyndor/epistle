//! Shared fixture for the tests that prove every authentication path applies
//! the same account rules: one directory with an account for each reason a
//! login may be refused, and the helpers the SMTP and IMAP sessions need to
//! present each kind of proof.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use crate::directory_store::AppPassword;
use crate::smtp::directory::Directory;
use crate::smtp::scram::{ScramCredentials, ScramStored};
use crate::test_support::fixtures;

/// The domain switched off in [`gate_directory`].
pub(crate) const OFF_DOMAIN: &str = "off.example";

/// The accounts of [`gate_directory`] and why each one is (or is not) allowed
/// to sign in. Every account has the same password and a SCRAM verifier, so a
/// refusal can only come from the account rules.
pub(crate) const OPEN: &str = "alice";
/// Administratively disabled.
pub(crate) const DISABLED: &str = "bob";
/// Has a TOTP secret, so a password alone is not enough.
pub(crate) const TWO_FACTOR: &str = "carol";
/// Its only address lives in a switched-off domain.
pub(crate) const OFF_DOMAIN_ACCOUNT: &str = "frank";
/// Its credentials were reset after a compromise and not replaced yet. It
/// keeps the password every other account has, so only the reset refuses it.
pub(crate) const RESET: &str = "dave";

/// Every protocol that authenticates. The match makes a new variant a compile
/// error here, so the parity checks cannot skip it.
pub(crate) fn every_protocol() -> [crate::config::Protocol; 9] {
	use crate::config::Protocol;
	fn complete(protocol: Protocol) {
		match protocol {
			Protocol::Smtp
			| Protocol::Submission
			| Protocol::Submissions
			| Protocol::Api
			| Protocol::Imaps
			| Protocol::Imap
			| Protocol::Pop3s
			| Protocol::ManageSieve
			| Protocol::WebDav => {}
		}
	}
	let all = [
		Protocol::Smtp,
		Protocol::Submission,
		Protocol::Submissions,
		Protocol::Api,
		Protocol::Imaps,
		Protocol::Imap,
		Protocol::Pop3s,
		Protocol::ManageSieve,
		Protocol::WebDav,
	];
	all.into_iter().for_each(complete);
	all
}

/// The TOTP secret of [`TWO_FACTOR`], raw bytes, fixed for the process.
pub(crate) fn totp_secret() -> [u8; 16] {
	static VALUE: std::sync::LazyLock<[u8; 16]> = std::sync::LazyLock::new(fixtures::bytes);
	*VALUE
}

/// A directory with one account per refusal reason, plus an open account.
pub(crate) fn gate_directory() -> Directory {
	let stored = ScramStored::from_credentials(&ScramCredentials::derive(
		fixtures::password(),
		fixtures::salt(),
		4096,
	));
	let names = [OPEN, DISABLED, TWO_FACTOR, OFF_DOMAIN_ACCOUNT, RESET];
	let hash = crate::smtp::auth::tests::base::hash(fixtures::password());
	Directory::new(
		["example.org".to_string(), OFF_DOMAIN.to_string()],
		[
			("alice@example.org".to_string(), OPEN.to_string()),
			("bob@example.org".to_string(), DISABLED.to_string()),
			("carol@example.org".to_string(), TWO_FACTOR.to_string()),
			("dave@example.org".to_string(), RESET.to_string()),
			(
				format!("frank@{OFF_DOMAIN}"),
				OFF_DOMAIN_ACCOUNT.to_string(),
			),
		],
	)
	.with_password_hashes(names.map(|name| (name.to_string(), hash.clone())))
	.with_scram(names.map(|name| (name.to_string(), stored.clone())))
	.with_totp([(
		TWO_FACTOR.to_string(),
		crate::totp::encode_base32(&totp_secret()),
	)])
	.with_disabled([DISABLED.to_string()])
	.with_credential_reset([RESET.to_string()])
	.with_disabled_domains([OFF_DOMAIN.to_string()])
}

/// [`gate_directory`] plus app passwords on `alice`: one expired and one
/// limited to a network the test peer is not on.
pub(crate) fn gate_directory_with_app_passwords() -> (Directory, &'static str, &'static str) {
	let secret_expired = fixtures::second_password();
	let secret_cidr = fixtures::wrong_password();
	let entry = |label: &str, secret: &str, expires_at, ip_cidr: Option<&str>| AppPassword {
		number: 0,
		rotated_from: 0,
		label: label.to_string(),
		hash: crate::smtp::auth::tests::base::hash(secret),
		expires_at,
		ip_cidr: ip_cidr.map(str::to_string),
		save_sent: None,
		account_id: None,
		protocols: None,
		created_at: None,
	};
	let directory = gate_directory().with_app_passwords([
		(
			OPEN.to_string(),
			entry("expired", secret_expired, Some(1), None),
		),
		(
			OPEN.to_string(),
			entry("elsewhere", secret_cidr, None, Some("198.51.100.0/24")),
		),
	]);
	(directory, secret_expired, secret_cidr)
}

/// A shared handle for a session.
pub(crate) fn gate_directory_arc() -> Arc<Directory> {
	Arc::new(gate_directory())
}

/// A verifier that trusts one throwaway ES256 key, and the key itself.
pub(crate) fn verifier_and_key() -> (Arc<crate::oauth::OauthVerifier>, EcdsaKeyPair, SystemRandom) {
	verifier_and_key_with(false)
}

/// [`verifier_and_key`], with the operator declaring (or not) that the
/// identity provider enforces a second factor itself.
pub(crate) fn verifier_and_key_with(
	second_factor_attested: bool,
) -> (Arc<crate::oauth::OauthVerifier>, EcdsaKeyPair, SystemRandom) {
	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
		.expect("generate signing key");
	let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
		.expect("load signing key");
	let public_b64 = B64.encode(pair.public_key().as_ref());
	let verifier = Arc::new(
		crate::oauth::OauthVerifier::new("https://idp.example", "mail", "ES256", &public_b64)
			.expect("verifier")
			.with_identity_policy(false, second_factor_attested),
	);
	(verifier, pair, rng)
}

/// The base64 SASL initial response of an OAUTHBEARER exchange carrying a
/// token the verifier trusts, issued for `email` and marked verified.
pub(crate) fn bearer_response(pair: &EcdsaKeyPair, rng: &SystemRandom, email: &str) -> String {
	bearer_response_verified(pair, rng, email, Some(true))
}

/// [`bearer_response`] with the `email_verified` claim as given (`None`
/// leaves it out).
pub(crate) fn bearer_response_verified(
	pair: &EcdsaKeyPair,
	rng: &SystemRandom,
	email: &str,
	verified: Option<bool>,
) -> String {
	let header = B64URL.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
	let mut claims = serde_json::json!({
		"iss": "https://idp.example",
		"aud": "mail",
		"email": email,
		"exp": 99_999_999_999u64,
	});
	if let Some(verified) = verified {
		claims["email_verified"] = verified.into();
	}
	let payload = B64URL.encode(serde_json::to_vec(&claims).expect("claims"));
	let input = format!("{header}.{payload}");
	let sig = pair.sign(rng, input.as_bytes()).expect("sign token");
	let token = format!("{input}.{}", B64URL.encode(sig.as_ref()));
	B64.encode(format!("n,a={email},\x01auth=Bearer {token}\x01\x01"))
}

/// The data directory the verifier of the built-in server asks for its
/// revocation list. It exists for the whole test run and holds no
/// revocation, so every token of that server is live.
static OWN_REVOCATIONS: std::sync::LazyLock<tempfile::TempDir> =
	std::sync::LazyLock::new(|| tempfile::tempdir().expect("tempdir"));

/// [`verifier_and_key`] for tokens of the built-in authorization server.
pub(crate) fn own_verifier_and_key()
-> (Arc<crate::oauth::OauthVerifier>, EcdsaKeyPair, SystemRandom) {
	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
		.expect("generate signing key");
	let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
		.expect("load signing key");
	let public_b64 = B64.encode(pair.public_key().as_ref());
	let verifier = Arc::new(
		crate::oauth::OauthVerifier::new("https://idp.example", "mail", "ES256", &public_b64)
			.expect("verifier")
			.with_own_tokens()
			.with_revocations(OWN_REVOCATIONS.path()),
	);
	(verifier, pair, rng)
}

/// The SASL initial response carrying a token of the built-in server for
/// `account`: a `sub` and no `email`. The token holds every scope of a mail
/// protocol and names itself, so a session is refused only by the account
/// rules and not by the token.
pub(crate) fn own_bearer_response(
	pair: &EcdsaKeyPair,
	rng: &SystemRandom,
	account: &str,
) -> String {
	own_bearer_response_for(pair, rng, account, None)
}

/// [`own_bearer_response`] for a token that also names `id`, the identifier
/// the account held when the token was issued, in its `aid` claim.
pub(crate) fn own_bearer_response_for(
	pair: &EcdsaKeyPair,
	rng: &SystemRandom,
	account: &str,
	id: Option<crate::directory_store::AccountId>,
) -> String {
	own_bearer_response_with_claims(pair, rng, account, id, "read write send")
}

/// [`own_bearer_response`] with the given protocol scope.
pub(crate) fn own_bearer_response_scoped(
	pair: &EcdsaKeyPair,
	rng: &SystemRandom,
	account: &str,
	scope: &str,
) -> String {
	own_bearer_response_with_claims(pair, rng, account, None, scope)
}

fn own_bearer_response_with_claims(
	pair: &EcdsaKeyPair,
	rng: &SystemRandom,
	account: &str,
	id: Option<crate::directory_store::AccountId>,
	scope: &str,
) -> String {
	let header = B64URL.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
	let mut claims = serde_json::json!({
		"iss": "https://idp.example",
		"aud": "mail",
		"sub": account,
		"exp": 99_999_999_999u64,
		"scope": scope,
		"jti": fixtures::fresh_secret(),
	});
	if let Some(id) = id {
		claims["aid"] = id.to_string().into();
	}
	let payload = B64URL.encode(serde_json::to_vec(&claims).expect("claims"));
	let input = format!("{header}.{payload}");
	let sig = pair.sign(rng, input.as_bytes()).expect("sign token");
	let token = format!("{input}.{}", B64URL.encode(sig.as_ref()));
	B64.encode(format!("n,a={account},\x01auth=Bearer {token}\x01\x01"))
}

/// A SCRAM-SHA-256 client-final message proving knowledge of `password`
/// against `server_first`, derived at the 4096 iterations the fixture
/// verifiers use. `client_first_bare` is the part of the client-first after
/// the GS2 header, such as `n=alice,r=CN`.
pub(crate) fn scram_client_final(
	client_first_bare: &str,
	server_first: &str,
	password: &str,
) -> String {
	use ring::{digest, hmac, pbkdf2};
	let field = |key: &str| {
		server_first
			.split(',')
			.find_map(|part| part.strip_prefix(key))
			.expect("field in server-first")
	};
	let salt = B64.decode(field("s=")).expect("base64 salt");
	let without_proof = format!("c=biws,r={}", field("r="));
	let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
	let mut salted = [0u8; 32];
	pbkdf2::derive(
		pbkdf2::PBKDF2_HMAC_SHA256,
		std::num::NonZeroU32::new(4096).expect("non-zero"),
		&salt,
		password.as_bytes(),
		&mut salted,
	);
	let client_key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &salted), b"Client Key");
	let stored_key = digest::digest(&digest::SHA256, client_key.as_ref());
	let signature = hmac::sign(
		&hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref()),
		auth_message.as_bytes(),
	);
	let proof: Vec<u8> = client_key
		.as_ref()
		.iter()
		.zip(signature.as_ref())
		.map(|(a, b)| a ^ b)
		.collect();
	format!("{without_proof},p={}", B64.encode(proof))
}

/// The current TOTP code of [`TWO_FACTOR`], six digits.
pub(crate) fn current_totp_code() -> String {
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|elapsed| elapsed.as_secs())
		.unwrap_or(0);
	format!("{:06}", crate::totp::totp(&totp_secret(), now))
}

/// A directory whose only account, `alice`, carries a SCRAM verifier as a
/// current install stores it: 600000 iterations and a random-looking salt. The
/// keys are arbitrary, which is enough to look at the challenge but never to
/// finish an exchange.
pub(crate) fn directory_with_production_verifier() -> Directory {
	use crate::smtp::scram::SCRAM_ITERATIONS;
	let stored = ScramStored::from_credentials(&ScramCredentials {
		salt: fixtures::salt().to_vec(),
		iterations: SCRAM_ITERATIONS,
		stored_key: [7u8; 32],
		server_key: [9u8; 32],
	});
	Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), OPEN.to_string())],
	)
	.with_password_hashes([(
		OPEN.to_string(),
		crate::smtp::auth::tests::base::hash(fixtures::password()),
	)])
	.with_scram([(OPEN.to_string(), stored)])
}

/// The `s=` salt and `i=` count of a server-first message.
pub(crate) fn salt_and_iterations(server_first: &str) -> (Vec<u8>, u32) {
	let field = |key: &str| {
		server_first
			.split(',')
			.find_map(|part| part.strip_prefix(key))
			.expect("field in server-first")
	};
	(
		B64.decode(field("s=")).expect("base64 salt"),
		field("i=").parse().expect("iteration count"),
	)
}

/// Revoke the token that [`own_bearer_response`] made, in the store that the
/// verifier of [`own_verifier_and_key`] reads. The token is named by its `jti`
/// claim, and the store keeps only the hash of it, as the server does.
pub(crate) fn revoke_own_bearer_response(response: &str) {
	let sasl =
		String::from_utf8(B64.decode(response).expect("base64 response")).expect("utf-8 response");
	let token = sasl
		.split("auth=Bearer ")
		.nth(1)
		.and_then(|rest| rest.split('\x01').next())
		.expect("bearer token");
	let payload = token.split('.').nth(1).expect("token payload");
	let claims: serde_json::Value =
		serde_json::from_slice(&B64URL.decode(payload).expect("payload base64")).expect("claims");
	let id = claims["jti"].as_str().expect("jti claim");
	let hash = crate::api::api_keys::sha256_hash(id);
	let store = format!("{{\"revoked\":{{\"{hash}\":99999999999}}}}");
	std::fs::write(OWN_REVOCATIONS.path().join("oauth_revocations.json"), store)
		.expect("revocation store written");
}
