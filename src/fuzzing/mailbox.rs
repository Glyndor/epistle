//! The mailbox adapter: the IMAP command line a client sends.

/// IMAP command line: the literal announcement the connection loop reads
/// before anything else, then the command parser. A line a client sends
/// by itself is at most `MAX_COMMAND_LINE`; the parser accepts longer ones
/// only once their literals are written into them, so the input is capped
/// at the client bound.
pub fn imap_command_line(line: &str) {
	if line.len() > crate::imap::command::MAX_COMMAND_LINE {
		return;
	}
	if let Some(literal) = crate::imap::command::literal_announcement_in_line(line) {
		std::hint::black_box(literal.size);
	}
	let _ = crate::imap::command::parse(line, crate::imap::command::DEFAULT_APPEND_LIMIT);
}
