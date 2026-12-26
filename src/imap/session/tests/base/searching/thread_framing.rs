//! A THREAD reply is one line per thread, whatever the subjects hold: no
//! subject text reaches the reply, so a CR or LF inside one cannot split it.

use super::*;

#[test]
fn a_subject_holding_line_breaks_does_not_split_a_thread_reply() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: a\rb\nc * THREAD\r\n\r\nbody\r\n");
	deliver(dir.path(), b"Subject: re: a\rb\nc\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	for line in [
		"a2 THREAD ORDEREDSUBJECT UTF-8 ALL",
		"a3 THREAD REFERENCES UTF-8 ALL",
	] {
		let response = text(&session.command_line(line));
		let tag = &line[..2];
		let thread_lines: Vec<&str> = response
			.split("\r\n")
			.filter(|line| line.starts_with("* THREAD"))
			.collect();
		assert_eq!(thread_lines.len(), 1, "{line}: {response}");
		assert!(
			response.contains(&format!("{tag} OK")),
			"{line}: {response}"
		);
	}
}
