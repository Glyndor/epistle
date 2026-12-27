//! Literals in the arguments of a command other than APPEND and REPLACE
//! (RFC 9051 §4.3, RFC 7888). The network layer collects each literal as it
//! collects an APPEND payload. Here the literal is written into the command
//! as a quoted string, so the parser reads one complete command, and the
//! bytes of a literal are never read as a command line.

use super::super::{Output, PendingCommand, ResponseCode, Session, tagged_bad};
use crate::imap::command::{
	LiteralAnnouncement, MAX_COMMAND_LITERAL, MAX_COMMAND_LITERALS, MAX_PRE_AUTH_LITERAL_OCTETS,
	literal_announcement_in_line, literal_announcement_in_tail, valid_tag,
};

/// The continuation request that asks for a synchronizing literal.
const PROCEED: &str = "+ ready for literal data\r\n";

/// The text of `line` before its trailing `{n}` or `{n+}`, and the
/// announcement itself. `None` when the line does not end in one.
fn split_announcement(line: &str) -> Option<(&str, LiteralAnnouncement)> {
	let literal = literal_announcement_in_tail(line)?;
	let trimmed = line.trim_end();
	let open = trimmed.rfind('{')?;
	Some((&trimmed[..open], literal))
}

impl Session {
	/// Start collecting the literal that ends `line`, when the line is a
	/// command other than APPEND or REPLACE that ends in one. `None` when the
	/// line carries no such literal.
	pub(in crate::imap::session) fn start_literal_command(&mut self, line: &str) -> Option<Output> {
		if literal_announcement_in_line(line).is_some() {
			return None;
		}
		let (text, literal) = split_announcement(line)?;
		let (tag, _) = line.split_once(' ')?;
		if !valid_tag(tag) {
			// The line is run as any other, and its answer carries no tag.
			return None;
		}
		Some(self.await_literal(tag.to_string(), text.to_string(), 0, None, literal))
	}

	/// Continue a command whose literal has been collected. `line` is either
	/// the rest of the command, which completes it, or it announces the next
	/// literal of the same command.
	pub(in crate::imap::session) fn continue_literal_command(
		&mut self,
		command: PendingCommand,
		line: &str,
	) -> Output {
		let PendingCommand {
			tag,
			mut text,
			literals,
			refused,
		} = command;
		if let Some((before, literal)) = split_announcement(line) {
			text.push_str(before);
			return self.await_literal(tag, text, literals, refused, literal);
		}
		text.push_str(line);
		match refused {
			Some(why) => tagged_bad(&tag, ResponseCode::ClientBug, why),
			None => self.run_line(&text),
		}
	}

	/// Write the literal `data` that the network layer collected into the
	/// command. A literal that is not UTF-8, or that holds a control
	/// character, makes the command fail once its line is complete, and the
	/// rest of the command is still read so that it is not run as a new one.
	/// A TAB is kept, as RFC 9051 allows it inside a quoted string; every
	/// other ASCII control character is refused.
	pub(in crate::imap::session) fn literal_argument(
		&mut self,
		command: PendingCommand,
		data: &[u8],
	) -> Output {
		let PendingCommand {
			tag,
			mut text,
			literals,
			refused,
		} = command;
		let value = std::str::from_utf8(data);
		let refused = refused.or(match value {
			Err(_) => Some("literal is not UTF-8"),
			Ok(value) if value.chars().any(|c| c.is_ascii_control() && c != '\t') => {
				Some("literal holds a control character")
			}
			Ok(_) => None,
		});
		if let (None, Ok(value)) = (refused, value) {
			text.push('"');
			for c in value.chars() {
				if c == '"' || c == '\\' {
					text.push('\\');
				}
				text.push(c);
			}
			text.push('"');
		}
		self.pending_command = Some(PendingCommand {
			tag,
			text,
			literals,
			refused,
		});
		Output::text(String::new())
	}

	/// Ask for the literal `literal` that follows `text`, the command so far,
	/// or refuse it. A synchronizing literal is refused before the client
	/// sends it. A non-synchronizing one is already on its way, so it is
	/// drained together with the rest of its line.
	fn await_literal(
		&mut self,
		tag: String,
		text: String,
		literals: usize,
		refused: Option<&'static str>,
		literal: LiteralAnnouncement,
	) -> Output {
		let authenticated = self.is_authenticated();
		let too_many = literals >= MAX_COMMAND_LITERALS;
		let too_large = literal.size > MAX_COMMAND_LITERAL
			|| (!authenticated
				&& self.pre_auth_literal_octets.saturating_add(literal.size)
					> MAX_PRE_AUTH_LITERAL_OCTETS);
		if too_many || too_large {
			let why = if too_many {
				"too many literals in one command"
			} else {
				"literal too large"
			};
			let mut output = Output::text(format!("{tag} BAD [TOOBIG] {why}\r\n"));
			if !literal.synchronizing {
				output.discard_literal = Some(literal.size);
			}
			return output;
		}
		if !authenticated {
			self.pre_auth_literal_octets =
				self.pre_auth_literal_octets.saturating_add(literal.size);
		}
		self.pending_command = Some(PendingCommand {
			tag,
			text,
			literals: literals + 1,
			refused,
		});
		let mut output = if literal.synchronizing {
			Output::text(PROCEED.to_string())
		} else {
			Output::text(String::new())
		};
		output.collect_literal = Some(literal.size);
		// Nothing but the rest of the command follows the literal, so the
		// network layer reads no trailer.
		output.literal_trailer = b"";
		output
	}
}
