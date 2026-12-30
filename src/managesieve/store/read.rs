//! Read-only operations for the account's named Sieve scripts.

use std::fs::{self, File};
use std::io::Read;

use super::{MAX_SCRIPT_BYTES, ScriptInfo, ScriptStore, StoreError};
use crate::util::path_containment::contained_child;

impl ScriptStore {
	/// The active script's name, if any.
	pub fn active_name(&self) -> Option<String> {
		let marker = contained_child(&self.dirs.as_ref()?.sieve_dir, ".active").ok()?;
		fs::read_to_string(marker)
			.ok()
			.filter(|name| !name.is_empty())
	}

	/// List every stored script with its active flag, id and revision.
	pub fn list(&self) -> Result<Vec<ScriptInfo>, StoreError> {
		self.snapshot().map(|(_, scripts)| scripts)
	}

	/// The store's change counter: it moves whenever the set of scripts,
	/// their content, their names or the active one changes, by whichever
	/// protocol, and at no other time. It is a tally for diagnosis; a client
	/// is shown `Self::state_id`, which a rebuilt index never repeats.
	pub fn state(&self) -> Result<u64, StoreError> {
		self.counted_snapshot().map(|(counter, _, _)| counter)
	}

	/// The opaque state of the scripts: a UUID v7 minted by every change, the
	/// nil UUID for a store that has never changed.
	pub fn state_id(&self) -> Result<uuid::Uuid, StoreError> {
		self.snapshot().map(|(state, _)| state)
	}

	/// The state and the scripts it covers, read together: the listing is
	/// exactly what the state says it is.
	pub fn snapshot(&self) -> Result<(uuid::Uuid, Vec<ScriptInfo>), StoreError> {
		self.counted_snapshot()
			.map(|(_, state, scripts)| (state, scripts))
	}

	/// The change counter, the state and the scripts, read together.
	fn counted_snapshot(&self) -> Result<(u64, uuid::Uuid, Vec<ScriptInfo>), StoreError> {
		let Some(mut txn) = self.read_txn()? else {
			return Ok((0, uuid::Uuid::nil(), Vec::new()));
		};
		let active = self.active_name();
		let scripts = txn
			.index
			.scripts
			.keys()
			.filter_map(|name| txn.info(name, active.as_deref()))
			.collect();
		// A reconcile that changed the index is a change, and is counted
		// before the listing is reported.
		txn.commit_in_place()?;
		Ok((txn.index.state, txn.state_id(), scripts))
	}

	/// Read a script's contents, bounded by [`MAX_SCRIPT_BYTES`].
	pub fn get(&self, name: &str) -> Result<String, StoreError> {
		let path = self.script_path(name)?;
		self.check_gate()?;
		let metadata = fs::symlink_metadata(&path).map_err(|error| {
			if error.kind() == std::io::ErrorKind::NotFound {
				StoreError::NoSuchScript
			} else {
				StoreError::Io
			}
		})?;
		if metadata.file_type().is_symlink() || !metadata.is_file() {
			return Err(StoreError::Io);
		}
		let file = File::open(path).map_err(|error| {
			if error.kind() == std::io::ErrorKind::NotFound {
				StoreError::NoSuchScript
			} else {
				StoreError::Io
			}
		})?;
		// Opening may have been slow: ask again before any of it is returned.
		self.check_gate()?;
		let mut bytes = Vec::with_capacity(MAX_SCRIPT_BYTES.min(8192));
		file.take(MAX_SCRIPT_BYTES as u64 + 1)
			.read_to_end(&mut bytes)
			.map_err(|_| StoreError::Io)?;
		if bytes.len() > MAX_SCRIPT_BYTES {
			return Err(StoreError::TooLarge);
		}
		String::from_utf8(bytes).map_err(|_| StoreError::Io)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn imapsieve_read_named_inactive_script() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice");
		store.put("draft", "keep;\r\n").expect("put");
		assert_eq!(store.get("draft").expect("get"), "keep;\r\n");
		assert!(!store.list().expect("list")[0].active);
	}

	#[test]
	fn imapsieve_read_size_boundary() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice");
		let sieve = store.dirs().expect("dirs").sieve_dir.clone();
		fs::create_dir_all(&sieve).expect("mkdir");
		let exact = "x".repeat(MAX_SCRIPT_BYTES);
		fs::write(sieve.join("exact.sieve"), &exact).expect("write exact");
		assert_eq!(
			store.get("exact").expect("exact read").len(),
			MAX_SCRIPT_BYTES
		);
		fs::write(sieve.join("over.sieve"), format!("{exact}x")).expect("write over");
		assert_eq!(store.get("over"), Err(StoreError::TooLarge));
	}

	#[test]
	fn imapsieve_read_containment() {
		let dir = tempfile::tempdir().expect("tempdir");
		let outside = tempfile::tempdir().expect("outside");
		let store = ScriptStore::new(dir.path(), "alice");
		assert_eq!(store.get("../outside"), Err(StoreError::InvalidName));
		#[cfg(unix)]
		{
			let sieve = store.dirs().expect("dirs").sieve_dir.clone();
			fs::create_dir_all(&sieve).expect("mkdir");
			let target = outside.path().join("outside.sieve");
			fs::write(&target, "secret").expect("write outside");
			std::os::unix::fs::symlink(&target, sieve.join("linked.sieve")).expect("symlink");
			assert_eq!(store.get("linked"), Err(StoreError::Io));
		}
	}

	#[test]
	fn get_with_the_gate_closed_reads_nothing() {
		let dir = tempfile::tempdir().expect("tempdir");
		ScriptStore::new(dir.path(), "alice")
			.put("draft", "keep;\r\n")
			.expect("put");
		let store = ScriptStore::new(dir.path(), "alice").only_while(|| false);
		assert_eq!(store.get("draft"), Err(StoreError::Io));
	}

	#[test]
	fn list_with_the_gate_closed_and_no_folder_is_refused() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice").only_while(|| false);
		assert!(matches!(store.list(), Err(StoreError::Io)));
	}

	#[cfg(unix)]
	#[test]
	fn get_refuses_a_named_pipe_promptly() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice");
		let sieve = store.dirs().expect("dirs").sieve_dir.clone();
		fs::create_dir_all(&sieve).expect("mkdir");
		let made = std::process::Command::new("mkfifo")
			.arg(sieve.join("pipe.sieve"))
			.status()
			.expect("mkfifo");
		assert!(made.success());
		let (sender, receiver) = std::sync::mpsc::channel();
		std::thread::spawn(move || sender.send(store.get("pipe")));
		let answer = receiver
			.recv_timeout(std::time::Duration::from_secs(10))
			.expect("the read waited on the pipe");
		assert_eq!(answer, Err(StoreError::Io));
	}

	#[test]
	fn get_refuses_a_script_that_is_not_utf8() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice");
		let sieve = store.dirs().expect("dirs").sieve_dir.clone();
		fs::create_dir_all(&sieve).expect("mkdir");
		fs::write(sieve.join("binary.sieve"), [0xff, 0xfe]).expect("write");
		assert_eq!(store.get("binary"), Err(StoreError::Io));
	}

	#[test]
	fn get_reads_an_empty_script_as_empty() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = ScriptStore::new(dir.path(), "alice");
		let sieve = store.dirs().expect("dirs").sieve_dir.clone();
		fs::create_dir_all(&sieve).expect("mkdir");
		fs::write(sieve.join("empty.sieve"), "").expect("write");
		assert_eq!(store.get("empty"), Ok(String::new()));
	}
}
