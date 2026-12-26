//! The backup writes each file into the archive before it opens the next one,
//! so the store is not read whole into memory before anything is written.

use super::*;
use std::cell::RefCell;
use std::rc::Rc;

/// An archive sink whose bytes can still be counted while the backup runs.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl std::io::Write for Shared {
	fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
		self.0.borrow_mut().extend_from_slice(buf);
		Ok(buf.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

/// Note how many archive bytes exist at every file open, and watch the next one.
fn observe(seen: Rc<RefCell<Vec<usize>>>, archive: Shared) {
	crate::util::fs_walk::rooted::hook::set(move || {
		seen.borrow_mut().push(archive.0.borrow().len());
		observe(seen.clone(), archive.clone());
	});
}

#[test]
fn a_file_is_archived_before_the_next_file_is_opened() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut state = 0x9e37_79b9_7f4a_7c15_u64;
	let bulk: Vec<u8> = (0..(1 << 20))
		.map(|_| {
			state ^= state << 13;
			state ^= state >> 7;
			state ^= state << 17;
			state as u8
		})
		.collect();
	std::fs::write(dir.path().join("a.bin"), &bulk).expect("write a");
	std::fs::write(dir.path().join("b.bin"), b"small").expect("write b");
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		dir.path()
	))
	.expect("config");
	let archive = Shared::default();
	let seen = Rc::new(RefCell::new(Vec::new()));
	observe(seen.clone(), archive.clone());
	let mut out = archive.clone();
	let mut warnings = Vec::new();
	assert_eq!(run(&config, &mut out, &mut warnings), ExitCode::SUCCESS);
	assert!(
		seen.borrow().iter().any(|&written| written > 0),
		"no archive byte was written before the second file was opened: {:?}",
		seen.borrow()
	);
}
