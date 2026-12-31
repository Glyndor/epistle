//! Encrypted archives: the key files, the chunks, and `backup`, `verify` and
//! `restore` over them.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::stream::{CHUNK, MAGIC, TAG_LEN};
use super::{Identity, Recipient, SealWriter, keygen, open};

mod archives;
mod chunks;
mod guard;
mod keys;
mod recipients;
mod staged;
mod verify;
mod wrap;

/// A key pair in `dir`: the identity file and the recipient file.
fn pair(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
	let identity = dir.join(name);
	let mut out = Vec::new();
	assert_eq!(keygen(&identity, false, &mut out), ExitCode::SUCCESS);
	let recipient = dir.join(format!("{name}.pub"));
	(identity, recipient)
}

/// `plain` sealed for the recipient in `recipient`.
fn seal(plain: &[u8], recipient: &Path) -> Vec<u8> {
	let recipient = Recipient::load(recipient).expect("recipient");
	let mut writer = SealWriter::new(Vec::new(), &recipient).expect("header");
	writer.write_all(plain).expect("write");
	writer.finish().expect("finish")
}

/// The plaintext of `sealed`, opened with the identity in `identity`.
fn unseal(sealed: &[u8], identity: &Path) -> io::Result<Vec<u8>> {
	let identity = Identity::load(identity).expect("identity");
	let mut plain = Vec::new();
	open(sealed, Some(&identity))?.read_to_end(&mut plain)?;
	Ok(plain)
}
