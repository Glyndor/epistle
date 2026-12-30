//! Which directories are too broad to be mounted for a certificate.

use std::path::Path;

use super::{broad, dedicated};

#[test]
fn a_home_directory_is_never_mounted() {
	for dir in ["/home/alice", "/home", "/root", "/etc", "/srv", "/var/lib"] {
		assert!(broad(Path::new(dir)), "{dir}");
	}
}

#[test]
fn a_directory_of_certificates_below_one_may_be() {
	for dir in [
		"/home/alice/certs",
		"/srv/certs",
		"/etc/letsencrypt/live/mail.example.org",
	] {
		assert!(!broad(Path::new(dir)), "{dir}");
	}
}

#[test]
fn a_folder_that_holds_only_the_pair_is_dedicated_and_anything_else_is_not() {
	let names = ["fullchain", "privkey"];
	let pair = || {
		let dir = tempfile::tempdir().expect("tempdir");
		for file in ["fullchain.pem", "privkey.pem"] {
			std::fs::write(dir.path().join(file), "x").expect("write");
		}
		dir
	};
	assert!(dedicated(pair().path(), &names));
	for other in ["notes.txt", "privkey"] {
		let dir = pair();
		std::fs::write(dir.path().join(other), "x").expect("write");
		assert!(!dedicated(dir.path(), &names), "{other}");
	}
	let dir = pair();
	std::fs::create_dir(dir.path().join("sub")).expect("subfolder");
	assert!(!dedicated(dir.path(), &names));
}
