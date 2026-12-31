//! For whom a key is published, which keys file counts, and what is refused.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use rcgen::{CertificateParams, KeyPair, SanType};
use tower::ServiceExt;

use super::fixtures::{key_body, openpgp, packet, smime};
use super::*;
use crate::directory_store::{AccountId, DynamicAccount};

fn add(store: &AccountStore, name: &str) {
	store
		.add(DynamicAccount {
			name: name.to_string(),
			addresses: vec![format!("{name}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			..DynamicAccount::default()
		})
		.expect("add account");
}

fn store(dir: &Path) -> Arc<AccountStore> {
	let store = Arc::new(
		AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	add(&store, "bob");
	store
}

/// The addresses `published` answers for, as domain and local part.
fn published_for(dir: &Path, store: &AccountStore) -> Vec<(String, String)> {
	let directory = store.handle().current();
	published(dir, &directory, &["example.org".to_string()])
		.expect("published")
		.into_iter()
		.map(|one| (one.domain, one.local))
		.collect()
}

fn refusal(input: &[u8]) -> KeyError {
	match parse(input) {
		Ok(_) => panic!("taken"),
		Err(error) => error,
	}
}

#[test]
fn a_key_that_also_names_another_account_is_published_for_its_holder_only() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	add(&store, "carol");
	let key = store
		.add_public_key(
			"bob",
			&openpgp(1, &["bob@example.org", "carol@example.org"]),
		)
		.expect("add");
	assert_eq!(key.addresses, ["bob@example.org", "carol@example.org"]);
	assert!(store.public_keys("carol").expect("list").is_empty());
	assert_eq!(
		published_for(dir.path(), &store),
		[("example.org".to_string(), "bob".to_string())]
	);
}

#[test]
fn a_keys_file_of_another_holder_of_the_name_is_neither_listed_nor_published() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store
		.add_public_key("bob", &openpgp(1, &["bob@example.org"]))
		.expect("add");
	assert_eq!(published_for(dir.path(), &store).len(), 1);
	let holder = account_folder::current_id(dir.path(), "bob")
		.expect("ids")
		.expect("bob has an identifier");
	let other = AccountId::new();
	assert_ne!(other, holder);
	let file = file_of(dir.path(), "bob").expect("path");
	let text = std::fs::read_to_string(&file).expect("read");
	assert!(text.contains(&holder.to_string()));
	std::fs::write(&file, text.replace(&holder.to_string(), &other.to_string())).expect("write");
	assert!(store.public_keys("bob").expect("list").is_empty());
	assert!(published_for(dir.path(), &store).is_empty());
}

#[test]
fn a_keys_file_that_cannot_be_parsed_is_neither_listed_nor_published() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store
		.add_public_key("bob", &openpgp(1, &["bob@example.org"]))
		.expect("add");
	std::fs::write(file_of(dir.path(), "bob").expect("path"), b"{\"keys\":").expect("write");
	assert!(matches!(store.public_keys("bob"), Err(KeyError::Io(_))));
	assert!(published_for(dir.path(), &store).is_empty());
}

#[test]
fn a_byte_after_a_der_certificate_is_refused() {
	let (mut der, _) = smime("bob@example.org");
	assert!(parse(&der).is_ok());
	der.push(0);
	assert!(matches!(
		refusal(&der),
		KeyError::Invalid("data follows the certificate")
	));
}

#[test]
fn a_key_names_sixteen_addresses_and_no_more() {
	for count in [MAX_ADDRESSES, MAX_ADDRESSES + 1] {
		let addresses: Vec<String> = (0..count).map(|n| format!("a{n}@example.org")).collect();
		let user_ids: Vec<&str> = addresses.iter().map(String::as_str).collect();
		let mut params = CertificateParams::default();
		params.subject_alt_names = user_ids
			.iter()
			.map(|address| SanType::Rfc822Name((*address).try_into().expect("ia5")))
			.collect();
		let certificate = params
			.self_signed(&KeyPair::generate().expect("key"))
			.expect("certificate");
		for input in [openpgp(1, &user_ids), certificate.der().as_ref().to_vec()] {
			if count == MAX_ADDRESSES {
				assert_eq!(parse(&input).expect("taken").addresses, addresses);
			} else {
				assert!(matches!(
					refusal(&input),
					KeyError::Invalid("the key names too many addresses")
				));
			}
		}
	}
}

#[test]
fn armor_that_is_not_base64_is_refused() {
	let block = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!\n\
	             -----END PGP PUBLIC KEY BLOCK-----\n";
	assert!(matches!(
		refusal(block.as_bytes()),
		KeyError::Invalid("the armor is not base64")
	));
	let certificate = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
	assert!(matches!(
		refusal(certificate.as_bytes()),
		KeyError::Invalid("the certificate does not parse")
	));
}

#[test]
fn the_same_key_twice_is_a_duplicate_and_one_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let input = openpgp(1, &["bob@example.org"]);
	store.add_public_key("bob", &input).expect("add");
	assert!(matches!(
		store.add_public_key("bob", &input),
		Err(KeyError::Duplicate)
	));
	assert_eq!(store.public_keys("bob").expect("list").len(), 1);
}

#[test]
fn a_stored_key_that_does_not_decode_is_left_out_beside_a_good_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let good = store
		.add_public_key("bob", &openpgp(1, &["bob@example.org"]))
		.expect("add");
	store
		.add_public_key("bob", &openpgp(2, &["bob@example.org"]))
		.expect("add");
	let file = file_of(dir.path(), "bob").expect("path");
	let mut stored: Stored =
		serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("parse");
	stored.keys[1].data = "!!!!".to_string();
	std::fs::write(&file, serde_json::to_vec(&stored).expect("json")).expect("write");
	let directory = store.handle().current();
	let found = published(dir.path(), &directory, &["example.org".to_string()]).expect("published");
	assert_eq!(
		found.into_iter().map(|one| one.key).collect::<Vec<_>>(),
		[good]
	);
}

#[test]
fn an_address_outside_the_published_domains_is_not_published() {
	let dir = tempfile::tempdir().expect("tempdir");
	let domains = ["example.org".to_string(), "other.org".to_string()];
	let store = AccountStore::open(
		dir.path(),
		domains.to_vec(),
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	let addresses = ["bob@example.org", "bob@other.org"];
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: addresses.map(str::to_string).to_vec(),
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			..DynamicAccount::default()
		})
		.expect("add account");
	store
		.add_public_key("bob", &openpgp(1, &addresses))
		.expect("add");
	let directory = store.handle().current();
	let domains_of = |served: &[String]| -> Vec<String> {
		published(dir.path(), &directory, served)
			.expect("published")
			.into_iter()
			.map(|one| one.domain)
			.collect()
	};
	assert_eq!(domains_of(&domains), ["example.org", "other.org"]);
	assert_eq!(domains_of(&domains[..1]), ["example.org"]);
}

/// What `gpg --export --armor` (2.4) writes for a throwaway Ed25519 key with a
/// Cv25519 subkey: packets of the old format.
const GPG_PUBLIC: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEazWqTRYJKwYBBAHaRw8BAQdAUB5Ehq4hnKg1iqaQmgoqYyrxYyE780QVB/Hg
V7DeS9q0FUJvYiA8Ym9iQGV4YW1wbGUub3JnPoiQBBMWCgA4FiEECeYbdi1ftLGJ
9lYTj3iXvNJBS4IFAms1qk0CGwMFCwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQ
j3iXvNJBS4IPEQEA67Kls5CZQ/yzxmz/wRUyJOhpEFNCXqPcph0TaEVJSpQBAPEu
4A9W25kOD0AxdBGOPGN8IvRkvC2fuKj1XtjS9NsFuDgEazWqTRIKKwYBBAGXVQEF
AQEHQNRQ8K69EhugA6ncw/aGODdavx6T8Qsz75AyNbOwExYVAwEIB4h4BBgWCgAg
FiEECeYbdi1ftLGJ9lYTj3iXvNJBS4IFAms1qk0CGwwACgkQj3iXvNJBS4JG6AD+
OgdpEQCA7uBMZJMTZxrC7ndB8hz1iwAwRzhU0xN3Wp4BAJR7pIglLeONYtfHpC3K
7sAn46rCTdxiekPhn5x2kmEA
=4+gz
-----END PGP PUBLIC KEY BLOCK-----
";

/// The fingerprint `gpg` lists for [`GPG_PUBLIC`].
const GPG_FINGERPRINT: &str = "09e61b762d5fb4b189f656138f7897bcd2414b82";

/// What `gpg --export` writes for the same key: the armored body, decoded.
fn gpg_binary() -> Vec<u8> {
	let body: String = GPG_PUBLIC
		.lines()
		.skip(2)
		.take_while(|line| !line.starts_with('='))
		.collect();
	BASE64.decode(body).expect("base64")
}

#[test]
fn a_key_exported_by_gpg_is_read_in_both_forms() {
	let binary = gpg_binary();
	assert_eq!(binary[..2], [0x98, 0x33]);
	for input in [GPG_PUBLIC.as_bytes(), &binary] {
		let parsed = parse(input).expect("taken");
		assert_eq!(parsed.kind, KeyKind::Openpgp);
		assert_eq!(parsed.fingerprint, GPG_FINGERPRINT);
		assert_eq!(parsed.addresses, ["bob@example.org"]);
		assert_eq!(parsed.bytes, binary);
	}
}

/// The secret export is not kept here. It differs from the public one in the
/// tags of its two key packets, 0x94 and 0x9c, which are set on the public
/// bytes, and in the label of its armor.
#[test]
fn an_export_with_secret_key_packets_is_refused() {
	for (at, public, secret) in [(0, 0x98, 0x94), (222, 0xb8, 0x9c)] {
		let mut binary = gpg_binary();
		assert_eq!(binary[at], public);
		binary[at] = secret;
		assert!(matches!(refusal(&binary), KeyError::Private));
	}
	let armored = GPG_PUBLIC.replace("PUBLIC KEY BLOCK", "PRIVATE KEY BLOCK");
	assert!(matches!(refusal(armored.as_bytes()), KeyError::Private));
}

#[test]
fn a_version_5_or_6_key_has_a_fingerprint_of_64_hex_digits() {
	for version in [5, 6] {
		let mut body = key_body(1);
		body[0] = version;
		let mut input = packet(6, &body);
		input.extend(packet(13, b"bob@example.org"));
		let fingerprint = parse(&input).expect("taken").fingerprint;
		assert_eq!(fingerprint.len(), 64, "{version}");
		assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
	}
}

#[test]
fn an_armor_without_its_end_or_with_a_second_block_is_refused() {
	let open = GPG_PUBLIC.replace("-----END PGP PUBLIC KEY BLOCK-----\n", "");
	assert!(matches!(
		refusal(open.as_bytes()),
		KeyError::Invalid("the armor is cut short")
	));
	let twice = format!("{GPG_PUBLIC}{GPG_PUBLIC}");
	assert!(matches!(
		refusal(twice.as_bytes()),
		KeyError::Invalid("more than one block in the file")
	));
}

#[tokio::test]
async fn an_smime_key_is_not_served_by_the_key_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let (der, _) = smime("bob@example.org");
	store.add_public_key("bob", &der).expect("add");
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n\
		 [wkd]\nenabled = true\n",
		dir.path()
	))
	.expect("config");
	let live = crate::editable::LiveConfig::new(config);
	let path = format!("/.well-known/openpgpkey/hu/{}", crate::wkd::hash("bob"));
	let get = || async {
		let request = Request::builder()
			.uri(&path)
			.header("host", "example.org")
			.body(Body::empty())
			.expect("request");
		let response = crate::wkd::router(&live, store.handle())
			.oneshot(request)
			.await
			.expect("response");
		let status = response.status();
		let body = axum::body::to_bytes(response.into_body(), usize::MAX)
			.await
			.expect("body");
		(status, body.to_vec())
	};
	assert_eq!(get().await.0, StatusCode::NOT_FOUND);
	store
		.add_public_key("bob", &gpg_binary())
		.expect("add openpgp");
	assert_eq!(get().await, (StatusCode::OK, gpg_binary()));
}
