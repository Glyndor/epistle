//! What is taken as a public key, and where it is kept.

use std::sync::Arc;

use super::fixtures::{key_body, openpgp, packet, smime};
use super::openpgp::MAX_PACKETS;
use super::*;
use crate::directory_store::DynamicAccount;
use crate::directory_store::removal::{QueuePolicy, remove_account};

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
	add_bob(&store);
	store
}

fn add_bob(store: &AccountStore) {
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec![
				"bob@example.org".to_string(),
				"bob+news@example.org".to_string(),
				"bób@example.org".to_string(),
			],
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			..DynamicAccount::default()
		})
		.expect("add bob");
}

fn refused(input: &[u8]) -> KeyError {
	match parse(input) {
		Ok(_) => panic!("taken"),
		Err(error) => error,
	}
}

#[test]
fn an_address_in_capitals_with_a_plus_or_outside_ascii_is_the_accounts_own() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	for (seed, user_id, address) in [
		(1, "Bob <BOB@Example.ORG>", "bob@example.org"),
		(2, "bob+news@example.org", "bob+news@example.org"),
		(3, "Bób <BÓB@example.org>", "bób@example.org"),
	] {
		let key = store
			.add_public_key("bob", &openpgp(seed, &[user_id]))
			.expect("add");
		assert_eq!(key.addresses, [address]);
		assert_eq!(key.fingerprint.len(), 40);
	}
	assert_eq!(store.public_keys("bob").expect("list").len(), 3);
}

#[test]
fn a_key_for_another_address_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	for input in [
		openpgp(1, &["eve@example.org"]),
		openpgp(1, &["no address here"]),
		smime("eve@example.org").0,
	] {
		assert!(matches!(
			store.add_public_key("bob", &input),
			Err(KeyError::Unmatched)
		));
	}
	assert!(matches!(
		store.add_public_key("nobody", &openpgp(1, &["bob@example.org"])),
		Err(KeyError::NoAccount)
	));
}

#[test]
fn a_certificate_that_is_cut_huge_or_made_of_too_many_packets_is_refused() {
	let whole = openpgp(1, &["bob@example.org"]);
	assert!(parse(&whole).is_ok());
	// Inside the user identifier, inside a length, and inside the key.
	for cut in [whole.len() - 1, whole.len() - 18, 10] {
		assert!(
			matches!(refused(&whole[..cut]), KeyError::Invalid(_)),
			"{cut}"
		);
	}
	assert!(matches!(
		refused(&vec![0xc0; MAX_INPUT_BYTES + 1]),
		KeyError::TooLarge
	));
	let mut large = whole.clone();
	large.extend(packet(2, &vec![0; MAX_KEY_BYTES]));
	assert!(matches!(refused(&large), KeyError::TooLarge));
	// A length that reaches past the file.
	let mut lying = vec![0xc6, 0xff, 0xff, 0xff, 0xff, 0xff];
	lying.extend(key_body(1));
	assert!(matches!(refused(&lying), KeyError::Invalid(_)));
	let mut many = whole.clone();
	for _ in 0..1000 {
		many.extend(packet(2, &[4]));
	}
	const _: () = assert!(MAX_PACKETS < 1000);
	assert!(matches!(
		refused(&many),
		KeyError::Invalid("too many packets")
	));
}

#[test]
fn private_material_is_refused_wherever_it_is() {
	let mut inside = openpgp(1, &["bob@example.org"]);
	inside.extend(packet(7, &key_body(2)));
	assert!(matches!(refused(&inside), KeyError::Private));
	assert!(matches!(
		refused(&packet(5, &key_body(1))),
		KeyError::Private
	));
	let (_, mut pem) = smime("bob@example.org");
	pem.push_str("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
	assert!(matches!(refused(pem.as_bytes()), KeyError::Private));
}

#[test]
fn two_certificates_are_not_one() {
	let mut two = openpgp(1, &["bob@example.org"]);
	two.extend(openpgp(2, &["bob@example.org"]));
	assert!(matches!(refused(&two), KeyError::Invalid(_)));
	let pem = smime("bob@example.org").1;
	assert!(matches!(
		refused(format!("{pem}{pem}").as_bytes()),
		KeyError::Invalid(_)
	));
}

#[test]
fn an_armored_certificate_reads_as_its_binary_form() {
	let binary = openpgp(1, &["bob@example.org"]);
	let armored = format!(
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: test\n\n{}\n=AAAA\n\
		 -----END PGP PUBLIC KEY BLOCK-----\n",
		BASE64.encode(&binary)
	);
	let read = parse(armored.as_bytes()).expect("armored");
	assert_eq!(read.bytes, binary);
	assert_eq!(
		read.fingerprint,
		parse(&binary).expect("binary").fingerprint
	);
}

#[test]
fn an_smime_certificate_is_read_from_pem_and_der_alike() {
	let (der, pem) = smime("Bob@Example.org");
	let from_pem = parse(pem.as_bytes()).expect("pem");
	let from_der = parse(&der).expect("der");
	assert_eq!(from_pem.fingerprint, from_der.fingerprint);
	assert_eq!(from_pem.fingerprint.len(), 64);
	assert_eq!(from_der.addresses, ["bob@example.org"]);
	assert!(matches!(
		refused(&der[..der.len() - 1]),
		KeyError::Invalid(_)
	));
}

#[test]
fn an_account_holds_a_bounded_number_of_keys() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	for seed in 0..MAX_KEYS {
		let seed = u8::try_from(seed).expect("seed");
		store
			.add_public_key("bob", &openpgp(seed, &["bob@example.org"]))
			.expect("add");
	}
	assert!(matches!(
		store.add_public_key("bob", &openpgp(200, &["bob@example.org"])),
		Err(KeyError::Full)
	));
	let first = store.public_keys("bob").expect("list")[0].clone();
	store
		.remove_public_key("bob", &first.fingerprint.to_uppercase())
		.expect("remove");
	assert!(matches!(
		store.remove_public_key("bob", &first.fingerprint),
		Err(KeyError::NotFound)
	));
}

#[tokio::test]
async fn removing_an_account_removes_its_keys() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	store
		.add_public_key("bob", &openpgp(1, &["bob@example.org"]))
		.expect("add");
	let spool = crate::storage::FsSpool::open(dir.path()).expect("spool");
	remove_account(&store, &spool, dir.path(), "bob", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	add_bob(&store);
	assert!(store.public_keys("bob").expect("list").is_empty());
}
