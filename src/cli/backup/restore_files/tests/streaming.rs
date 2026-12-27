//! A restore lays each file down as the archive reaches it: a file is renamed
//! into place before the rest of the archive is read, so the archive is never
//! held in memory whole.

use std::io::{self, Read};

use super::{DURABILITY, lay_stream};
use crate::cli::backup::tar_format::{Reader, Writer};

/// An archive reader that notes every read in the durability log.
struct Logged<R>(R);

impl<R: Read> Read for Logged<R> {
	fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
		DURABILITY.with(|log| log.borrow_mut().push("read".to_string()));
		self.0.read(buf)
	}
}

#[test]
fn a_file_is_laid_down_before_the_rest_of_the_archive_is_read() {
	let mut writer = Writer::new(Vec::new(), None).expect("writer");
	writer
		.member("data/a.eml", 0o600, 5, &mut &b"alpha"[..])
		.expect("first member");
	writer
		.member("data/notes/b.eml", 0o600, 5, &mut &b"bravo"[..])
		.expect("second member");
	let tar = writer.finish().expect("end marker");
	let data = tempfile::tempdir().expect("tempdir");
	DURABILITY.with(|log| log.borrow_mut().clear());
	lay_stream(&mut Reader::new(Logged(&tar[..]), u64::MAX), data.path()).expect("lay");
	let log = DURABILITY.with(|log| log.borrow().clone());
	let renamed = log.iter().position(|event| event == "rename a.eml");
	let last_read = log.iter().rposition(|event| event == "read");
	assert!(
		matches!((renamed, last_read), (Some(r), Some(read)) if r < read),
		"a.eml is renamed into place before the archive is read to its end: {log:?}"
	);
}
