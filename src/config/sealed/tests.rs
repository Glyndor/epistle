use std::path::{Path, PathBuf};

use super::*;
use crate::config::{ConfigError, S3BlobConfig};

mod parsing;

fn private(path: &Path, content: &str) {
	use std::os::unix::fs::PermissionsExt;
	std::fs::write(path, content).expect("write");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// A directory with a storage key and the keys that key gives.
fn keyed() -> (tempfile::TempDir, PathBuf, MessageCrypto) {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().join("server.key");
	private(
		&key,
		&crate::storage::generate_key_base64().expect("csprng"),
	);
	let crypto = MessageCrypto::from_config(Some(&crate::config::Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(key.clone()),
		..crate::config::Storage::default()
	}))
	.expect("crypto");
	(dir, key, crypto)
}

/// A configuration with a secret in every kind of inline setting.
fn config_text(dir: &Path, key: &Path, secret: &dyn Fn(&str) -> String) -> String {
	format!(
		"hostname = \"mail.example.org\"\ndata_dir = {data:?}\n\
		 domains = [\"example.org\", \"acme.test\"]\n\
		 srs_secret = \"{srs}\"\n\
		 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n\
		 [[srs_domain]]\nname = \"example.org\"\nsecret = \"{own}\"\n\
		 previous_secret = \"{previous}\"\n\
		 [[transport]]\nkind = \"relay\"\nhost = \"smtp.example.net\"\nport = 587\n\
		 starttls = true\nusername = \"u\"\npassword = \"{relay}\"\n\
		 [dns]\nprovider = \"route53\"\nzone = \"example.org\"\ntoken = \"{token}\"\n\
		 access_key = \"{access}\"\nsecret_key = \"{aws}\"\nconsumer_key = \"{consumer}\"\n\
		 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{hook}\"\n\
		 [[tenant]]\nname = \"acme\"\ndomains = [\"acme.test\"]\n\
		 [tenant.webhook]\nurl = \"https://hooks.example/acme\"\nsecret = \"{tenant}\"\n\
		 [ldap]\nurl = \"ldaps://ldap.example.org\"\nbind_dn = \"cn=mail\"\n\
		 bind_password = \"{ldap}\"\nbase_dn = \"dc=example\"\nuser_filter = \"(uid=%s)\"\n",
		data = dir.join("data"),
		srs = secret("srs-shared-secret-value"),
		own = secret("srs-own-secret-value-1"),
		previous = secret("srs-old-secret-value-2"),
		relay = secret("relay-password"),
		token = secret("dns-token"),
		access = secret("dns-access-key"),
		aws = secret("dns-secret-key"),
		consumer = secret("dns-consumer-key"),
		hook = secret("webhook-secret"),
		tenant = secret("tenant-webhook-secret"),
		ldap = secret("ldap-password"),
	)
}

const NAMES: [&str; 11] = [
	"srs_secret",
	"srs_domain[0].secret",
	"srs_domain[0].previous_secret",
	"transport[0].password",
	"dns.token",
	"dns.access_key",
	"dns.secret_key",
	"dns.consumer_key",
	"webhook.secret",
	"tenant[0].webhook.secret",
	"ldap.bind_password",
];

fn load(dir: &Path, text: &str) -> Result<Config, ConfigError> {
	let path = dir.join("mail.toml");
	private(&path, text);
	Config::load(&path)
}

fn opened(config: &Config) -> Vec<String> {
	let relay = config.transport[0].password.clone().expect("password");
	let webhook = config.webhook.as_ref().expect("webhook");
	let ldap = config.ldap.as_ref().expect("ldap");
	let srs = config.srs_domain("example.org").expect("srs");
	vec![
		config.srs_secret.clone().expect("srs"),
		srs.secret.clone(),
		srs.previous_secret.clone().expect("previous"),
		relay,
		webhook.secret.clone().expect("secret"),
		ldap.bind_password.clone(),
	]
}

#[test]
fn a_sealed_value_and_a_plain_one_load_the_same_in_every_setting() {
	let (dir, key, crypto) = keyed();
	let plain = load(
		dir.path(),
		&config_text(dir.path(), &key, &|value| value.to_string()),
	)
	.expect("plain loads");
	let sealed_text = config_text(dir.path(), &key, &|value| {
		seal(&crypto, value).expect("seal")
	});
	let sealed = load(dir.path(), &sealed_text).expect("sealed loads");
	assert_eq!(opened(&sealed), opened(&plain));
	// Every inline setting is named, in one list or the other.
	for name in &NAMES {
		assert!(
			plain.sealing.plain.iter().any(|held| held == name),
			"{name} not reported plain: {:?}",
			plain.sealing.plain
		);
		assert!(
			sealed.sealing.sealed.iter().any(|held| held == name),
			"{name} not reported sealed: {:?}",
			sealed.sealing.sealed
		);
	}
	assert!(
		sealed.sealing.plain.is_empty(),
		"{:?}",
		sealed.sealing.plain
	);
}

#[test]
fn another_key_stops_the_load_with_the_setting_and_no_value() {
	let (dir, key, _) = keyed();
	let (_other_dir, _, other) = keyed();
	let value = seal(&other, "relay-password").expect("seal");
	let text = config_text(dir.path(), &key, &|plain| {
		if plain == "relay-password" {
			value.clone()
		} else {
			plain.to_string()
		}
	});
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("transport[0].password"), "{error}");
	assert!(!error.contains("relay-password"), "{error}");
	assert!(!error.contains(&value), "{error}");
}

#[test]
fn a_sealed_value_without_any_key_stops_the_load() {
	let (dir, _, crypto) = keyed();
	let value = seal(&crypto, "hook").expect("seal");
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
		 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{value}\"\n",
		dir.path().join("data")
	);
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("webhook.secret"), "{error}");
}

#[test]
fn one_secret_sealed_twice_gives_two_values() {
	let (_dir, _, crypto) = keyed();
	let first = seal(&crypto, "same").expect("seal");
	let second = seal(&crypto, "same").expect("seal");
	assert_ne!(first, second);
	for value in [first, second] {
		assert_eq!(open(&crypto, &value), Some(("same".to_string(), false)));
	}
}

#[test]
fn the_largest_secret_seals_and_reads_back() {
	let (dir, _, crypto) = keyed();
	let plain = "a".repeat(MAX_PLAIN_SECRET_BYTES);
	let sealed = seal(&crypto, &plain).expect("seal at limit");
	assert!(sealed.len() as u64 <= MAX_SECRET_BYTES);

	let file = dir.path().join("secret");
	private(&file, &sealed);
	let read = read_bounded(&file).expect("read sealed file");
	assert_eq!(open(&crypto, &read).expect("open sealed file").0, plain);
}

#[test]
fn a_secret_over_the_limit_leaves_the_file_unchanged() {
	let (dir, _, crypto) = keyed();
	let file = dir.path().join("secret");
	let original = "old secret";
	private(&file, original);

	let error = seal(&crypto, &"a".repeat(MAX_PLAIN_SECRET_BYTES + 1)).expect_err("refused");
	assert!(
		error.contains(&MAX_PLAIN_SECRET_BYTES.to_string()),
		"{error}"
	);
	assert_eq!(
		std::fs::read_to_string(file).expect("original file"),
		original
	);
}

#[test]
fn an_empty_secret_still_seals_and_opens() {
	let (_dir, _, crypto) = keyed();
	let sealed = seal(&crypto, "").expect("seal empty secret");
	assert_eq!(open(&crypto, &sealed), Some((String::new(), false)));
}

#[test]
fn the_readers_of_secret_files_open_sealed_content() {
	let (dir, _, crypto) = keyed();
	install(&crypto);
	let file = dir.path().join("secret");
	private(&file, &seal(&crypto, "from-a-file").expect("seal"));

	let token = crate::dns::provider::ScopedSecret::from_file("example.org", &file).expect("token");
	assert_eq!(token.token(), "from-a-file");
	let password = crate::db::read_password_file_contents(&file).expect("password");
	assert_eq!(password, "from-a-file");
	let s3 = S3BlobConfig {
		endpoint: "https://s3.example.net".into(),
		bucket: "mail".into(),
		region: "us-east-1".into(),
		access_key_id: "id".into(),
		secret_access_key_env: None,
		secret_access_key_file: Some(file),
	};
	assert_eq!(s3.resolve_secret().expect("s3"), "from-a-file");
}

#[test]
fn a_sealed_file_no_key_opens_is_never_read_as_the_secret() {
	let (dir, _, _) = keyed();
	let (_other_dir, _, other) = keyed();
	let file = dir.path().join("secret");
	private(&file, &seal(&other, "unreachable").expect("seal"));
	assert!(crate::dns::provider::ScopedSecret::from_file("example.org", &file).is_err());
	assert!(crate::db::read_password_file_contents(&file).is_err());
}

#[test]
fn a_key_that_does_not_load_is_named_with_the_sealed_setting() {
	let (dir, key, crypto) = keyed();
	let value = seal(&crypto, "hook").expect("seal");
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
		 [storage]\nencryption_key_file = {key:?}\nretired_key_files = [{:?}]\n\
		 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{value}\"\n",
		dir.path().join("data"),
		dir.path().join("gone.key")
	);
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("webhook.secret"), "{error}");
	assert!(error.contains("gone.key"), "{error}");
}

#[test]
fn a_secret_file_over_the_limit_is_not_read() {
	let (dir, _, _) = keyed();
	let file = dir.path().join("secret");
	private(&file, &"a".repeat(70_000));

	assert!(crate::dns::provider::ScopedSecret::from_file("example.org", &file).is_err());
	assert!(crate::db::read_password_file_contents(&file).is_err());
	let s3 = S3BlobConfig {
		endpoint: "https://s3.example.net".into(),
		bucket: "mail".into(),
		region: "us-east-1".into(),
		access_key_id: "id".into(),
		secret_access_key_env: None,
		secret_access_key_file: Some(file),
	};
	assert!(s3.resolve_secret().is_err());
}

#[test]
fn a_value_with_the_prefix_that_does_not_open_is_refused_by_name() {
	let (dir, key, _) = keyed();
	let text = config_text(dir.path(), &key, &|plain| {
		if plain == "relay-password" {
			"enc:v1:not-an-envelope".to_string()
		} else {
			plain.to_string()
		}
	});
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("transport[0].password"), "{error}");
	assert!(error.contains("epistle secret seal"), "{error}");
	assert!(!error.contains("not-an-envelope"), "{error}");
}

#[test]
fn a_secret_file_with_the_prefix_that_does_not_open_is_refused_by_name() {
	let (dir, key, _) = keyed();
	let file = dir.path().join("dns.token");
	private(&file, "enc:v1:not-an-envelope\n");
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n\
		 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n\
		 [dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\ntoken_file = {file:?}\n",
		dir.path().join("data")
	);
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("dns.token_file"), "{error}");
	assert!(!error.contains("not-an-envelope"), "{error}");
}

#[test]
fn a_setting_that_is_not_a_secret_keeps_its_text_with_the_prefix() {
	let (dir, key, _) = keyed();
	let text = config_text(dir.path(), &key, &|plain| plain.to_string())
		.replace("username = \"u\"", "username = \"enc:v1:not-an-envelope\"")
		+ "# enc:v1:comment\n";
	let config = load(dir.path(), &text).expect("loads");
	assert_eq!(
		config.transport[0].username.as_deref(),
		Some("enc:v1:not-an-envelope")
	);
	assert!(
		config.sealing.sealed.is_empty(),
		"{:?}",
		config.sealing.sealed
	);
}

#[test]
fn a_database_url_carries_a_secret_where_the_driver_reads_one() {
	for (url, held) in [
		("postgres://epistle:s3cret@db.internal/mail", true),
		("postgres://epistle@db.internal/mail?password=s3cret", true),
		("postgres://epistle@db.internal/mail", false),
		(
			"postgres://epistle@db.internal/mail?sslpassword=s3cret",
			false,
		),
		("not a url password=s3cret", true),
		("not a url", false),
	] {
		assert_eq!(carries_secret("database.url", url), held, "{url}");
	}
}

/// A new ES256 key pair, PKCS#8 and public key in base64.
fn signing_pair() -> (String, String) {
	use base64::Engine;
	use base64::engine::general_purpose::STANDARD;
	use ring::rand::SystemRandom;
	use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

	let rng = SystemRandom::new();
	let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("key");
	let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
		.expect("pair");
	(
		STANDARD.encode(pkcs8.as_ref()),
		STANDARD.encode(key.public_key().as_ref()),
	)
}

/// Loads a configuration with the database, token issuer, blob and provider
/// secrets. With `in_files`, the database password and the signing key come
/// from files instead of the configuration text.
fn load_other_slots(sealed: bool, in_files: bool) -> Config {
	let (dir, key, crypto) = keyed();
	let held = |plain: &str| {
		if sealed {
			seal(&crypto, plain).expect("seal")
		} else {
			plain.to_string()
		}
	};
	let file = |name: &str, content: &str| {
		let path = dir.path().join(name);
		private(&path, &held(content));
		path
	};
	let (signing, public) = signing_pair();
	let database = if in_files {
		format!(
			"url = \"postgres://epistle@db.internal/mail\"\npassword_file = {:?}",
			file("db.password", "s3cret")
		)
	} else {
		format!(
			"url = \"{}\"",
			held("postgres://epistle:s3cret@db.internal/mail")
		)
	};
	let signing = if in_files {
		format!("signing_key_file = {:?}", file("signing.key", &signing))
	} else {
		format!("signing_key = \"{}\"", held(&signing))
	};
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {data:?}\ndomains = [\"example.org\"]\n\
		 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n\
		 [storage.blobs]\nbackend = \"s3\"\nendpoint = \"https://s3.example.net\"\n\
		 bucket = \"mail\"\nregion = \"us-east-1\"\naccess_key_id = \"id\"\n\
		 secret_access_key_file = {blobs:?}\n\
		 [database]\n{database}\ntls = \"insecure\"\n\
		 [oauth]\nissuer = \"https://mail.example.org\"\naudience = \"mail\"\n\
		 algorithm = \"ES256\"\npublic_key = \"{public}\"\n{signing}\n\
		 [dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\n\
		 token_file = {token:?}\ncredentials_file = {credentials:?}\n",
		data = dir.path().join("data"),
		blobs = file("blobs.key", "blob-secret"),
		token = file("dns.token", "dns-token"),
		credentials = file("dns.json", "dns-credentials"),
	);
	load(dir.path(), &text).expect("loads")
}

const FILE_NAMES: [&str; 3] = [
	"storage.blobs.secret_access_key_file (file contents)",
	"dns.token_file (file contents)",
	"dns.credentials_file (file contents)",
];

#[test]
fn the_database_issuer_blob_and_provider_secrets_are_listed() {
	for (in_files, mut sealed_names, mut plain_names) in [
		(
			false,
			vec!["database.url", "oauth.signing_key"],
			vec!["database.url", "oauth.signing_key"],
		),
		(
			true,
			vec![
				"database.password_file (file contents)",
				"oauth.signing_key_file (file contents)",
			],
			// The database server reads its password file, so it is never
			// listed as one to seal.
			vec!["oauth.signing_key_file (file contents)"],
		),
	] {
		sealed_names.extend(FILE_NAMES);
		plain_names.extend(FILE_NAMES);
		sealed_names.sort_unstable();
		plain_names.sort_unstable();

		let sealed = load_other_slots(true, in_files).sealing;
		let mut names = sealed.sealed.clone();
		names.sort_unstable();
		assert_eq!(names, sealed_names);
		assert!(sealed.plain.is_empty(), "{:?}", sealed.plain);

		let plain = load_other_slots(false, in_files).sealing;
		let mut names = plain.plain.clone();
		names.sort_unstable();
		assert_eq!(names, plain_names);
		assert!(plain.sealed.is_empty(), "{:?}", plain.sealed);
	}
}

#[test]
fn a_token_file_sealed_with_another_key_stops_the_load_by_name() {
	let (dir, key, _) = keyed();
	let (_other_dir, _, other) = keyed();
	let value = seal(&other, "dns-token").expect("seal");
	let file = dir.path().join("dns.token");
	private(&file, &value);
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n\
		 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n\
		 [dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\ntoken_file = {file:?}\n",
		dir.path().join("data")
	);
	let error = load(dir.path(), &text).expect_err("refused").to_string();
	assert!(error.contains("dns.token_file"), "{error}");
	assert!(!error.contains(&value), "{error}");
	assert!(!error.contains("dns-token"), "{error}");
}

#[test]
fn a_reference_in_a_secret_setting_is_not_listed_as_readable() {
	let (dir, key, _) = keyed();
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
		 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n\
		 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"${{HOME}}\"\n",
		dir.path().join("data")
	);
	let config = load(dir.path(), &text).expect("loads");
	assert!(
		config.sealing.plain.is_empty(),
		"{:?}",
		config.sealing.plain
	);
}

#[test]
fn a_secret_file_at_the_limit_is_read_whole_and_one_byte_more_is_not() {
	let dir = tempfile::tempdir().expect("tempdir");
	let file = dir.path().join("secret");
	private(&file, &"a".repeat(65_536));
	assert_eq!(read_bounded(&file).expect("at the limit").len(), 65_536);

	private(&file, &"a".repeat(65_537));
	let error = read_bounded(&file).expect_err("over the limit").to_string();
	assert!(
		error.contains("it is too large for a secret file"),
		"{error}"
	);
}

#[test]
fn a_sealed_value_is_written_back_sealed_with_encryption_off() {
	let (dir, key, _) = keyed();
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
		 [storage]\nencrypt_at_rest = false\nencryption_key_file = {key:?}\n",
		dir.path().join("data")
	);
	let config = load(dir.path(), &text).expect("loads");
	let written = seal_for_write(&config, "new-token", true).expect("sealed");
	let crypto = MessageCrypto::from_full_config(&config).expect("crypto");
	assert_eq!(open(&crypto, &written).expect("opens").0, "new-token");
	assert_eq!(
		seal_for_write(&config, "new-token", false).expect("unchanged"),
		"new-token"
	);
}
