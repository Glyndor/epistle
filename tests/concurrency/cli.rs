//! The `epistle` binary as a child process, with the mbox and Maildir fixtures
//! the import, backup and restore cases feed it. A held stdin is the hook that
//! stops one run between two storage steps while another run goes on.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use epistle::imap::mailbox::{Flag, Snapshot};
use epistle::storage::MessageCrypto;

use super::support::{CASE_BUDGET, message};

/// Lines in each fixture message; the stored copy is compared with the whole of it.
pub const LINES: usize = 8;

/// The `From ` line that starts an mbox entry.
const SEPARATOR: &[u8] = b"From concurrency@epistle.test Fri Oct 30 12:00:00 2026\r\n";

pub fn binary() -> PathBuf {
	PathBuf::from(env!("CARGO_BIN_EXE_epistle"))
}

/// A configuration file with the data directory `data`, owner-only as the binary requires.
pub fn config(root: &Path, name: &str, data: &Path) -> PathBuf {
	let path = root.join(name);
	std::fs::write(
		&path,
		format!(
			"hostname = \"mail.epistle.test\"\ndata_dir = \"{}\"\n",
			data.display()
		),
	)
	.expect("write configuration");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
		.expect("owner-only configuration");
	path
}

/// Start the binary with piped standard streams; the caller owns the child.
pub fn spawn(args: &[&str]) -> Child {
	Command::new(binary())
		.args(args)
		.env("NO_COLOR", "1")
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("start epistle")
}

/// Run the binary to its end with an empty standard input.
pub fn run(args: &[&str]) -> Output {
	let mut child = spawn(args);
	drop(child.stdin.take());
	child.wait_with_output().expect("wait for epistle")
}

/// Run the binary to its end, feeding it `input` on standard input.
pub fn run_with_input(args: &[&str], input: &[u8]) -> Output {
	let mut child = spawn(args);
	let mut stdin = child.stdin.take().expect("piped standard input");
	// A run that refuses before it reads its input closes the pipe first.
	match stdin.write_all(input) {
		Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
			panic!("feed standard input: {error}")
		}
		_ => {}
	}
	drop(stdin);
	child.wait_with_output().expect("wait for epistle")
}

/// The mbox entry of message `id`: its separator line, its whole body and the
/// blank line that ends an entry.
fn entry(id: usize) -> Vec<u8> {
	let mut bytes = SEPARATOR.to_vec();
	bytes.extend_from_slice(&message(id, LINES, false));
	bytes.extend_from_slice(b"\r\n");
	bytes
}

/// The mbox stream of `ids`, in order.
pub fn mbox(ids: &[usize]) -> Vec<u8> {
	ids.iter().flat_map(|id| entry(*id)).collect()
}

/// The mbox stream of `ids` (at least two), cut where the first entry ends:
/// the head holds the first entry and the separator of the second, so the
/// import stores the first entry and then waits for the rest of the stream.
pub fn mbox_held(ids: &[usize]) -> (Vec<u8>, Vec<u8>) {
	assert!(ids.len() >= 2, "a held stream needs two entries");
	let mut head = entry(ids[0]);
	head.extend_from_slice(SEPARATOR);
	// The second entry starts with the separator the head already carries.
	let mut rest = entry(ids[1])[SEPARATOR.len()..].to_vec();
	for id in &ids[2..] {
		rest.extend_from_slice(&entry(*id));
	}
	(head, rest)
}

/// A Maildir tree of `ids` under `root`; the messages in `seen` carry the Seen flag.
pub fn maildir(root: &Path, ids: &[usize], seen: &[usize]) -> PathBuf {
	let dir = root.join("maildir");
	let cur = dir.join("cur");
	std::fs::create_dir_all(&cur).expect("maildir");
	for id in ids {
		let info = if seen.contains(id) { ":2,S" } else { "" };
		std::fs::write(
			cur.join(format!("{id:04}.eml{info}")),
			message(*id, LINES, false),
		)
		.expect("maildir message");
	}
	dir
}

/// Count of the messages in the INBOX of `data`, as they are on disk.
pub fn stored(data: &Path) -> usize {
	std::fs::read_dir(data.join("accounts/tester/new"))
		.map(|entries| {
			entries
				.flatten()
				.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
				.count()
		})
		.unwrap_or(0)
}

/// Poll until `count` messages are stored in the INBOX of `data`. The wait is
/// on a state the held run reached, not on a time it is expected to take.
pub fn wait_for_stored(data: &Path, count: usize) {
	let deadline = Instant::now() + CASE_BUDGET;
	while stored(data) < count {
		assert!(
			Instant::now() < deadline,
			"the held run stored {} of {count} messages",
			stored(data)
		);
		std::thread::sleep(Duration::from_millis(2));
	}
}

/// The UIDs and flags of the INBOX of `data`, as a mail session would see them.
pub fn inbox(data: &Path) -> Vec<(u32, bool)> {
	Snapshot::open(data, "tester", "INBOX", &MessageCrypto::disabled())
		.expect("open INBOX")
		.messages()
		.map(|message| {
			let seen = message.flags.iter().any(|flag| matches!(flag, Flag::Seen));
			(message.uid, seen)
		})
		.collect()
}

/// Every regular file under `root`, by its path relative to `root`.
pub fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
	fn walk(base: &Path, dir: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
		let Ok(entries) = std::fs::read_dir(dir) else {
			return;
		};
		for entry in entries.flatten() {
			let path = entry.path();
			if path.is_dir() {
				walk(base, &path, found);
			} else if path.is_file() {
				let name = path
					.strip_prefix(base)
					.expect("path under the tree root")
					.display()
					.to_string();
				found.insert(name, std::fs::read(&path).expect("read tree file"));
			}
		}
	}
	let mut found = BTreeMap::new();
	walk(root, root, &mut found);
	found
}
