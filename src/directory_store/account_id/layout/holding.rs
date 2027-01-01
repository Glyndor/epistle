//! What two folders that record one name hold, counted from the names and
//! times of their files: no message is opened.

use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The most entries looked at in one folder. A larger one is not counted.
const MAX_ENTRIES: usize = 200_000;

/// One account folder and the messages in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Holding {
	/// Where the folder is, or would be.
	pub(crate) path: String,
	/// The number of messages, or `None` when they could not be counted.
	pub(crate) messages: Option<u64>,
	/// When the newest message was written.
	pub(crate) newest: Option<String>,
}

/// The two folders of one name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Folders {
	/// The one under the identifier the account does not hold.
	pub(crate) recorded: Holding,
	/// The one of the identifier the account holds now.
	pub(crate) held: Holding,
	/// Whether a command that moves the first over the second is offered.
	pub(crate) command_offered: bool,
}

impl Holding {
	pub(super) fn of(folder: &Path) -> Self {
		let (messages, newest) = match count(folder) {
			Ok((messages, newest)) => (Some(messages), newest),
			Err(_) => (None, None),
		};
		Holding {
			path: folder.display().to_string(),
			messages,
			newest: newest
				.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
				.map(|since| crate::clock::rfc3339(since.as_secs())),
		}
	}

	/// The path with what it holds, for a person to read.
	pub(super) fn describe(&self) -> String {
		let holds = match (self.messages, &self.newest) {
			(None, _) => "messages could not be counted".to_string(),
			(Some(count), None) => format!("{count} messages"),
			(Some(count), Some(newest)) => format!("{count} messages, newest {newest}"),
		};
		format!("'{}' ({holds})", self.path)
	}
}

/// The messages under `folder` and the time of the newest. A folder that does
/// not exist holds none. A link inside it is an error, since what it leads to
/// is not counted.
fn count(folder: &Path) -> io::Result<(u64, Option<SystemTime>)> {
	let (mut messages, mut newest, mut seen) = (0, None, 0);
	let mut pending = vec![folder.to_path_buf()];
	while let Some(directory) = pending.pop() {
		let entries = match std::fs::read_dir(&directory) {
			Err(error) if error.kind() == ErrorKind::NotFound && directory == folder => break,
			entries => entries?,
		};
		for entry in entries {
			let entry = entry?;
			seen += 1;
			let kind = entry.file_type()?;
			if seen > MAX_ENTRIES || kind.is_symlink() {
				return Err(io::Error::other("the folder cannot be counted"));
			}
			if kind.is_dir() {
				pending.push(entry.path());
			} else if entry.path().extension().is_some_and(|ext| ext == "eml") {
				messages += 1;
				newest = newest.max(Some(entry.metadata()?.modified()?));
			}
		}
	}
	Ok((messages, newest))
}
