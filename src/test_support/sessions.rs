//! What the tests of a signed-in session need: a real TCP connection, a TLS
//! client on it, and the changes an administrator makes to an account, each
//! through the store call the API and the command line use.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::directory_store::{AccountStore, AppPassword, AppPasswordStore};

use super::{accounts, fixtures};

/// How often the servers under test check a session.
pub(crate) const TICK: Duration = Duration::from_millis(50);

/// The longest a test waits for anything.
pub(crate) const LIMIT: Duration = Duration::from_secs(2);

/// A connected pair over the loopback interface: client, then server.
pub(crate) async fn pair() -> (TcpStream, TcpStream) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let address = listener.local_addr().expect("address");
	let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
	(client.expect("connect"), accepted.expect("accept").0)
}

/// The TLS client of `mail.example.org` on `stream`, trusting `cert`.
pub(crate) async fn tls(stream: TcpStream, cert: CertificateDer<'static>) -> TlsStream<TcpStream> {
	let mut roots = RootCertStore::empty();
	roots.add(cert).expect("trust cert");
	crate::tls::ensure_crypto_provider();
	let config = ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let name = ServerName::try_from("mail.example.org").expect("name");
	TlsConnector::from(Arc::new(config))
		.connect(name, stream)
		.await
		.expect("handshake")
}

/// What the server sends up to and including `needle`.
pub(crate) async fn read_until<S: AsyncRead + Unpin>(stream: &mut S, needle: &str) -> String {
	let mut seen = String::new();
	let mut chunk = [0u8; 4096];
	while !seen.contains(needle) {
		let read = tokio::time::timeout(LIMIT, stream.read(&mut chunk))
			.await
			.unwrap_or_else(|_| panic!("no {needle:?} in time: {seen:?}"))
			.expect("read");
		assert!(read > 0, "closed before {needle:?}: {seen:?}");
		seen.push_str(&String::from_utf8_lossy(&chunk[..read]));
	}
	seen
}

/// Everything the server sends until it closes the connection, which it must
/// do within [`LIMIT`]. How long that took is printed under `what`.
pub(crate) async fn until_closed<S: AsyncRead + Unpin>(stream: &mut S, what: &str) -> String {
	let started = tokio::time::Instant::now();
	let mut seen = Vec::new();
	let mut chunk = [0u8; 4096];
	tokio::time::timeout(LIMIT, async {
		loop {
			match stream.read(&mut chunk).await {
				Ok(0) | Err(_) => break,
				Ok(read) => seen.extend_from_slice(&chunk[..read]),
			}
		}
	})
	.await
	.unwrap_or_else(|_| panic!("{what}: still open after {LIMIT:?}"));
	eprintln!("ENDED {what}: {} ms", started.elapsed().as_millis());
	String::from_utf8_lossy(&seen).into_owned()
}

/// A change that ends the sessions opened with the former credentials.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Change {
	/// An administrator sets a new password.
	Password,
	/// The account is suspended.
	Suspended,
	/// The account is removed.
	Removed,
	/// A second factor is enrolled.
	SecondFactorAdded,
	/// The second factor is removed, for the user to enrol again.
	SecondFactorReset,
}

/// Every [`Change`].
pub(crate) const CHANGES: [Change; 5] = [
	Change::Password,
	Change::Suspended,
	Change::Removed,
	Change::SecondFactorAdded,
	Change::SecondFactorReset,
];

impl Change {
	/// What the account needs before anyone signs in for this change.
	pub(crate) fn prepare(self, store: &AccountStore) {
		if matches!(self, Change::SecondFactorReset) {
			enrol(store, "alice");
		}
	}

	/// The secret the session signs in with: an account with a second factor
	/// takes an app password here.
	pub(crate) fn secret(self, store: &AccountStore) -> String {
		match self {
			Change::SecondFactorReset => app_password(store, "alice", "client"),
			_ => fixtures::password().to_string(),
		}
	}

	/// Make the change to `alice`.
	pub(crate) fn apply(self, store: &AccountStore) {
		match self {
			Change::Password => new_password(store, "alice"),
			Change::Suspended => accounts::disable(store, "alice"),
			Change::Removed => {
				store.remove("alice").expect("remove");
			}
			Change::SecondFactorAdded => enrol(store, "alice"),
			Change::SecondFactorReset => store.set_totp("alice", None).expect("totp"),
		}
	}
}

/// A change that ends no session of `alice`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Unrelated {
	/// Another account gets a new password.
	OtherAccount,
	/// The mailbox quota moves.
	Quota,
	/// The account gets another address.
	Alias,
}

/// Every [`Unrelated`] change.
pub(crate) const UNRELATED: [Unrelated; 3] =
	[Unrelated::OtherAccount, Unrelated::Quota, Unrelated::Alias];

impl Unrelated {
	/// Make the change.
	pub(crate) fn apply(self, store: &AccountStore) {
		match self {
			Unrelated::OtherAccount => new_password(store, "bob"),
			Unrelated::Quota => {
				store
					.set_quota_bytes("alice", Some(1 << 30))
					.expect("quota");
			}
			Unrelated::Alias => store
				.add_address("alice", "sales@example.org")
				.expect("alias"),
		}
	}
}

/// Set a new password for `name`.
pub(crate) fn new_password(store: &AccountStore, name: &str) {
	let hash = crate::smtp::auth::tests::base::hash(&fixtures::fresh_secret());
	store.set_password_hash(name, hash, None).expect("password");
}

fn enrol(store: &AccountStore, name: &str) {
	store
		.set_totp(name, Some(fixtures::fresh_secret()))
		.expect("totp");
}

/// Give `account` an app password under `label` and return its secret.
pub(crate) fn app_password(store: &AccountStore, account: &str, label: &str) -> String {
	let secret = fixtures::fresh_secret();
	store
		.add_app_password(
			account,
			AppPassword {
				number: 0,
				rotated_from: 0,
				label: label.to_string(),
				hash: crate::smtp::auth::tests::base::hash(&secret),
				expires_at: None,
				ip_cidr: None,
				save_sent: None,
				account_id: None,
				protocols: None,
				created_at: None,
			},
		)
		.expect("app password");
	secret
}

/// Revoke one app password the way `epistle app-password revoke` does, and
/// reload the file as the running server does when it changes.
pub(crate) fn revoke(dir: &Path, store: &AccountStore, account: &str, label: &str) {
	AppPasswordStore::open(dir)
		.expect("open")
		.remove(account, label)
		.expect("remove");
	store.reload_app_passwords().expect("reload");
}

/// A store whose `alice` holds a hash below the cost in force, which her next
/// sign-in rewrites.
pub(crate) fn store_with_weak_hash(dir: &Path) -> Arc<AccountStore> {
	let weak = crate::smtp::auth::cost::Argon2Cost {
		memory_kib: 8_192,
		iterations: 1,
		parallelism: 1,
	};
	let salt = crate::smtp::auth::fresh_salt().expect("salt");
	let hash = crate::smtp::auth::hash_password_with_cost(fixtures::password(), weak, &salt)
		.expect("hash");
	let store = accounts::store(dir, &[]);
	store
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: hash,
			..Default::default()
		})
		.expect("add account");
	store.into_shared()
}

/// The password hash `alice` holds.
pub(crate) fn stored_hash(store: &AccountStore) -> String {
	store.dynamic_account("alice").expect("alice").password_hash
}

/// Wait until the hash of `alice` is no longer `before`.
pub(crate) async fn rewritten(store: &AccountStore, before: &str) {
	tokio::time::timeout(LIMIT, async {
		while stored_hash(store) == before {
			tokio::time::sleep(TICK).await;
		}
	})
	.await
	.expect("the hash is rewritten");
}
