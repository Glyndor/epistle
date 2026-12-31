//! The read error of a `[tls]` file says which step fails and for whom.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Hop, hops};
use crate::config::Tls;

/// A pair in `dir`; `dir` is canonical so that the paths compare.
fn pair(dir: &Path) -> Tls {
	let certified =
		rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("certificate");
	let tls = Tls {
		cert_file: dir.join("fullchain.pem"),
		key_file: dir.join("privkey.pem"),
		client_ca: None,
	};
	std::fs::write(&tls.cert_file, certified.cert.pem()).expect("certificate");
	std::fs::write(&tls.key_file, certified.signing_key.serialize_pem()).expect("key");
	tls
}

fn chmod(path: &Path, mode: u32) {
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn canonical(dir: &tempfile::TempDir) -> PathBuf {
	std::fs::canonicalize(dir.path()).expect("canonical")
}

fn read_error(tls: &Tls) -> String {
	crate::tls::acceptor(tls)
		.err()
		.expect("the pair cannot be read")
		.to_string()
}

fn is_root() -> bool {
	// SAFETY: geteuid takes no arguments and cannot fail.
	unsafe { libc::geteuid() == 0 }
}

#[test]
fn an_unreadable_key_says_who_owns_it_and_who_tried() {
	if is_root() {
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let tls = pair(&canonical(&dir));
	chmod(&tls.key_file, 0o000);
	let message = read_error(&tls);
	assert!(message.contains("cannot be opened (owner "), "{message}");
	assert!(message.contains("mode 0000"), "{message}");
	assert!(message.contains("this process runs as uid "), "{message}");
	assert!(message.contains("setfacl"), "{message}");
	assert!(!message.contains("chown"), "{message}");
	assert!(!message.contains("BEGIN"), "{message}");
}

#[test]
fn an_untraversable_directory_is_named() {
	if is_root() {
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let closed = canonical(&dir).join("closed");
	std::fs::create_dir(&closed).expect("directory");
	let tls = pair(&closed);
	chmod(&closed, 0o600);
	let message = read_error(&tls);
	chmod(&closed, 0o700);
	let wanted = format!("directory {} cannot be traversed", closed.display());
	assert!(message.contains(&wanted), "{message}");
	assert!(message.contains("mode 0600"), "{message}");
}

#[test]
fn a_dangling_symlink_says_where_it_points() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = canonical(&dir);
	let mut tls = pair(&root);
	tls.cert_file = root.join("linked.pem");
	symlink("gone/cert.pem", &tls.cert_file).expect("symlink");
	let message = read_error(&tls);
	assert!(
		message.contains("is a symlink to gone/cert.pem"),
		"{message}"
	);
	let wanted = format!("{} does not exist", root.join("gone").display());
	assert!(message.contains(&wanted), "{message}");
}

#[test]
fn a_certbot_layout_needs_the_live_and_the_archive_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = canonical(&dir);
	let (live, archive) = (root.join("live"), root.join("archive"));
	std::fs::create_dir(&live).expect("live");
	std::fs::create_dir(&archive).expect("archive");
	std::fs::write(archive.join("cert1.pem"), "x").expect("file");
	symlink("../archive/cert1.pem", live.join("cert.pem")).expect("symlink");
	let wanted: Vec<Hop> = [live.clone(), archive]
		.into_iter()
		.map(|dir| Hop {
			source: Some(dir.clone()),
			dir,
		})
		.collect();
	assert_eq!(hops(&live.join("cert.pem")), wanted);
}

#[test]
fn a_fifo_in_place_of_the_certificate_is_diagnosed_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let fifo = canonical(&dir).join("fifo.pem");
	let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("path");
	// SAFETY: path is a valid NUL-terminated string that outlives the call.
	assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
	let (sent, received) = std::sync::mpsc::channel();
	let probe = fifo.clone();
	std::thread::spawn(move || {
		let _ = sent.send(super::describe(&probe));
	});
	let message = received
		.recv_timeout(Duration::from_secs(30))
		.expect("the diagnosis returns");
	let wanted = format!("{} is not a regular file", fifo.display());
	assert!(message.contains(&wanted), "{message}");
}

#[test]
fn a_certbot_link_to_the_certificate_is_followed_as_the_loader_does() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = canonical(&dir);
	let mut tls = pair(&root);
	std::fs::create_dir(root.join("archive")).expect("archive");
	std::fs::create_dir(root.join("live")).expect("live");
	std::fs::rename(&tls.cert_file, root.join("archive/cert1.pem")).expect("move");
	tls.cert_file = root.join("live/cert.pem");
	symlink("../archive/cert1.pem", &tls.cert_file).expect("symlink");
	assert!(crate::tls::acceptor(&tls).is_ok());
	let message = super::describe(&tls.cert_file);
	let wanted = format!(
		"the file {} opens",
		root.join("live/../archive/cert1.pem").display()
	);
	assert!(message.contains(&wanted), "{message}");
}

#[test]
fn a_parent_step_needs_the_directory_it_leaves() {
	if is_root() {
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let root = canonical(&dir);
	let mut tls = pair(&root);
	let closed = root.join("closed");
	std::fs::create_dir(&closed).expect("directory");
	tls.key_file = closed.join("../privkey.pem");
	chmod(&closed, 0o600);
	let message = read_error(&tls);
	chmod(&closed, 0o700);
	let wanted = format!("directory {} cannot be traversed", closed.display());
	assert!(message.contains(&wanted), "{message}");
	assert!(!message.contains(" opens ("), "{message}");
}

#[test]
fn repeated_leading_parent_steps_of_a_relative_path_are_kept() {
	let message = super::describe(Path::new("../../epistle-no-such-file.pem"));
	assert!(
		message.contains("../../epistle-no-such-file.pem does not exist"),
		"{message}"
	);
}
