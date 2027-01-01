//! A link that leads to the folder of a former holder of the name is followed
//! by no login and no delivery, whatever came of its repair at start.

use super::super::ratelimit::{
	auth_plain, expect_reply, expect_reply_first_digit, tls_connector, tls_session,
};
use super::super::*;
use crate::storage::lock::FileLock;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

const FORMER: &str = "01890a5d-ac96-774b-bcce-b302099a8057";

pub(super) struct Server {
	pub(super) task: tokio::task::JoinHandle<std::io::Result<()>>,
	smtp: std::net::SocketAddr,
	pub(super) imap: std::net::SocketAddr,
	pub(super) cert: tokio_rustls::rustls::pki_types::CertificateDer<'static>,
}

/// Start `serve` over `dir/data` with the accounts alice and bob, a submission
/// and an IMAP listener.
async fn started(dir: &Path) -> Server {
	started_with(dir, &["alice", "bob"]).await
}

/// [`started`] with the accounts `names`.
pub(super) async fn started_with(dir: &Path, names: &[&str]) -> Server {
	let password = crate::test_support::fixtures::password();
	let hash = crate::smtp::auth::hash_password(password).expect("hash");
	let smtp = crate::test_support::fixtures::free_port();
	let imap = crate::test_support::fixtures::free_port();
	let account = |name: &str| {
		format!(
			"[[accounts]]\nname = '{name}'\naddresses = ['{name}@example.org']\npassword_hash = '{hash}'\n"
		)
	};
	let mut config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n{}\
		 [[listeners]]\nkind = 'submissions'\naddr = '127.0.0.1'\nport = {smtp}\n\
		 [[listeners]]\nkind = 'imaps'\naddr = '127.0.0.1'\nport = {imap}\n",
		dir.join("data").display(),
		names.iter().map(|name| account(name)).collect::<String>(),
	))
	.expect("config");
	let cert = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("cert");
	let tls = crate::config::Tls {
		cert_file: dir.join("cert.pem"),
		key_file: dir.join("key.pem"),
		client_ca: None,
	};
	std::fs::write(&tls.cert_file, cert.cert.pem()).expect("cert file");
	std::fs::write(&tls.key_file, cert.signing_key.serialize_pem()).expect("key file");
	config.tls = Some(tls);
	let mut task = tokio::spawn(super::super::super::serve(
		config,
		ServeRole::Mail,
		None,
		None,
	));
	for port in [smtp, imap] {
		super::answered(port, &mut task).await;
	}
	Server {
		task,
		smtp: ([127, 0, 0, 1], smtp).into(),
		imap: ([127, 0, 0, 1], imap).into(),
		cert: cert.cert.der().clone(),
	}
}

/// Submit one message from bob to alice and return the reply that ended it:
/// the first refusal, or the one to the message.
async fn submit(server: &Server) -> String {
	let mut tls = tls_session(server.smtp, tls_connector(server.cert.clone())).await;
	let plain = auth_plain("bob", crate::test_support::fixtures::password());
	tls.write_all(b"EHLO c.example.org\r\n")
		.await
		.expect("ehlo");
	expect_reply(&mut tls, "250").await;
	let mut reply = String::new();
	for command in [
		format!("AUTH PLAIN {plain}\r\n"),
		"MAIL FROM:<bob@example.org>\r\n".to_string(),
		"RCPT TO:<alice@example.org>\r\n".to_string(),
		"DATA\r\n".to_string(),
		"From: bob@example.org\r\nSubject: hi\r\n\r\nhello\r\n.\r\n".to_string(),
	] {
		tls.write_all(command.as_bytes()).await.expect("command");
		reply = expect_reply_first_digit(&mut tls).await;
		if !reply.starts_with(['2', '3']) {
			break;
		}
	}
	reply
}

/// Sign alice in over IMAP and return the reply to opening her inbox, or the
/// one that refused the login.
async fn open_inbox(server: &Server) -> String {
	let mut tls = tls_session(server.imap, tls_connector(server.cert.clone())).await;
	expect_reply(&mut tls, "*").await;
	let password = crate::test_support::fixtures::password();
	tls.write_all(format!("a LOGIN alice \"{password}\"\r\n").as_bytes())
		.await
		.expect("login");
	let login = expect_reply(&mut tls, "a").await;
	if !login.starts_with("a OK") {
		return login;
	}
	tls.write_all(b"b SELECT INBOX\r\n").await.expect("select");
	expect_reply(&mut tls, "b").await
}

fn messages(folder: &Path) -> usize {
	std::fs::read_dir(folder.join("new")).map_or(0, |entries| {
		entries
			.filter_map(Result::ok)
			.filter(|entry| entry.path().extension().is_some_and(|kind| kind == "eml"))
			.count()
	})
}

/// `accounts/alice` linked to the folder of a former holder of the name, which
/// still has its mail.
fn stale_link(data: &Path) -> PathBuf {
	let accounts = data.join("accounts");
	let former = accounts.join("by-id").join(FORMER);
	std::fs::create_dir_all(former.join("new")).expect("former inbox");
	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	std::fs::write(former.join(".account-name"), "alice\n").expect("record");
	std::fs::write(former.join(".retired"), "").expect("that holder was retired");
	std::fs::write(former.join("new/1.eml"), "Subject: former\r\n\r\nmail\r\n").expect("message");
	std::os::unix::fs::symlink(Path::new("by-id").join(FORMER), accounts.join("alice"))
		.expect("link");
	former
}

async fn assert_refused(server: &Server, data: &Path, former: &Path) {
	let delivered = submit(server).await;
	assert!(delivered.starts_with('4'), "delivery: {delivered}");
	let opened = open_inbox(server).await;
	assert!(
		opened.starts_with("a NO") || opened.starts_with("b NO"),
		"login: {opened}"
	);
	assert_eq!(messages(former), 1, "delivered into the former folder");
	assert_eq!(
		crate::directory_store::account_layout::misled(data).expect("status"),
		["alice"]
	);
}

#[tokio::test]
async fn a_stale_link_left_beside_another_holder_is_not_served() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let former = stale_link(&data);
	let _other = FileLock::store_shared(&data).expect("the other server");

	let server = started(dir.path()).await;

	assert_refused(&server, &data, &former).await;
	server.task.abort();
}

/// The permission mode refuses the account by itself, so this passes without
/// the identifiers the server holds too: the skipped repair is what proves them.
#[tokio::test]
async fn a_start_that_cannot_list_by_id_refuses_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let former = stale_link(&data);
	let by_id = data.join("accounts/by-id");
	std::fs::set_permissions(&by_id, std::fs::Permissions::from_mode(0o111)).expect("mode");
	// Root lists it all the same, and then the repair does not fail.
	if std::fs::read_dir(&by_id).is_err() {
		let server = started(dir.path()).await;

		assert_refused(&server, &data, &former).await;
		server.task.abort();
	}
	std::fs::set_permissions(&by_id, std::fs::Permissions::from_mode(0o700)).expect("mode");
}

#[tokio::test]
async fn a_folder_under_its_name_beside_another_holder_is_served() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let folder = data.join("accounts/alice");
	std::fs::create_dir_all(folder.join("new")).expect("inbox");
	let _other = FileLock::store_shared(&data).expect("the other server");

	let server = started(dir.path()).await;

	let delivered = submit(&server).await;
	assert!(delivered.starts_with('2'), "delivery: {delivered}");
	assert_eq!(messages(&folder), 1);
	let opened = open_inbox(&server).await;
	assert!(opened.starts_with("b OK"), "login: {opened}");
	server.task.abort();
}
