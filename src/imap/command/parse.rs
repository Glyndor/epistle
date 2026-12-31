//! Parsing of one client line: its tag, its verb and its arguments, and the
//! values the line carries.

use super::Command;
use super::error::ParseError;
use super::fetch::parse_fetch;
use super::select_params;
use super::sequence_set::parse_sequence_set;
use super::syntax::Tagged;

/// Maximum command line length accepted, excluding CRLF and literals.
///
/// RFC 7162 §4 asks servers to take at least 8000 octets, but an RFC 2971
/// ID command at its own maximum (30 pairs of 30 and 1024 octet strings)
/// is 31.8 KB, so 32 KiB is the smallest round bound that holds it. The
/// line decoder scans each byte once and the recursive parsers cap their
/// nesting, so the bound limits memory and work per line, not stack depth.
pub const MAX_COMMAND_LINE: usize = 32 * 1024;

/// Most literals one command other than APPEND or REPLACE may carry.
pub const MAX_COMMAND_LITERALS: usize = 64;

/// Largest literal, in octets, that a command other than APPEND or REPLACE
/// may carry. APPEND and REPLACE are bounded by APPENDLIMIT instead.
pub const MAX_COMMAND_LITERAL: usize = 8 * 1024;

/// Literal octets a connection may send before it has signed in, in all.
pub const MAX_PRE_AUTH_LITERAL_OCTETS: usize = 4 * 1024;

/// Longest command line once its literals are written into it as quoted
/// strings: the line itself is at most [`MAX_COMMAND_LINE`], and every octet
/// of each literal may take two once it is escaped. `split_line` applies
/// this bound to the line with its literals folded in; the connection reader
/// applies [`MAX_COMMAND_LINE`] to the physical line, which carries the
/// literal markers and not their content.
pub const MAX_LITERAL_COMMAND_LINE: usize =
	MAX_COMMAND_LINE + MAX_COMMAND_LITERALS * 2 * MAX_COMMAND_LITERAL;

/// Default per-listener APPENDLIMIT (RFC 7889) when no
/// `max_message_size` is configured: the SMTP `MAX_MESSAGE_SIZE` it shares.
pub const DEFAULT_APPEND_LIMIT: usize = crate::smtp::session::MAX_MESSAGE_SIZE;

/// Whether `line` holds a control character that RFC 9051 does not allow at
/// that place. A quoted string opens at a `"` that starts an argument and ends
/// at the next `"` that is not escaped; a TAB is allowed inside one, as
/// QUOTED-CHAR allows it. Every other control character is refused.
fn has_refused_control(line: &str) -> bool {
	let mut quoted = false;
	let mut escaped = false;
	let mut previous = ' ';
	for c in line.chars() {
		if c.is_ascii_control() && !(c == '\t' && quoted) {
			return true;
		}
		if quoted {
			if escaped {
				escaped = false;
			} else if c == '\\' {
				escaped = true;
			} else if c == '"' {
				quoted = false;
			}
		} else if c == '"' && matches!(previous, ' ' | '(') {
			quoted = true;
		}
		previous = c;
	}
	false
}

/// Split a line into its validated tag, verb and argument text.
pub(super) fn split_line(line: &str) -> Result<(String, &str, &str), ParseError> {
	if line.len() > MAX_LITERAL_COMMAND_LINE || has_refused_control(line) {
		return Err(ParseError::Malformed);
	}
	let (tag, rest) = line.split_once(' ').ok_or(ParseError::Malformed)?;
	if !valid_tag(tag) {
		return Err(ParseError::Malformed);
	}
	let (verb, args) = match rest.split_once(' ') {
		Some((verb, args)) => (verb, args),
		None => (rest, ""),
	};
	Ok((tag.to_string(), verb, args))
}

/// Whether `tag` is a tag the server accepts: one to 32 characters of
/// `A-Za-z0-9.-_`. The tag of every answer is one of these, whatever the
/// client wrote. A `+` is not part of a tag (RFC 9051), because the answer
/// would read as a continuation request.
pub(crate) fn valid_tag(tag: &str) -> bool {
	!tag.is_empty()
		&& tag.len() <= 32
		&& tag
			.chars()
			.all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
}

/// Parse one command line. LOGIN and AUTHENTICATE carry credentials and are
/// refused here as unknown: they parse through [`super::parse_line`] into
/// their own types, so a `Command` never holds a secret.
pub fn parse(line: &str, append_limit: usize) -> Result<Tagged, ParseError> {
	let (tag, verb, args) = split_line(line)?;

	let command = match verb.to_ascii_uppercase().as_str() {
		"CAPABILITY" => no_args(&tag, args, Command::Capability)?,
		"NOOP" => no_args(&tag, args, Command::Noop)?,
		"CHECK" => no_args(&tag, args, Command::Check)?,
		"NAMESPACE" => no_args(&tag, args, Command::Namespace)?,
		"ID" => Command::Id,
		"LOGOUT" => no_args(&tag, args, Command::Logout)?,
		"STARTTLS" => no_args(&tag, args, Command::StartTls)?,
		"COMPRESS" => {
			let mut parts = args.split_whitespace();
			let Some(algorithm) = parts.next() else {
				return Err(ParseError::BadArguments(tag));
			};
			if parts.next().is_some() {
				return Err(ParseError::BadArguments(tag));
			}
			Command::Compress {
				algorithm: algorithm.to_ascii_uppercase(),
			}
		}
		"LIST" => super::list::parse_list(&tag, args)?,
		"SELECT" => Command::Select {
			mailbox: parse_mailbox(&tag, select_params::strip_select_params(args))?,
			qresync: select_params::parse_qresync(args),
		},
		"EXAMINE" => Command::Examine {
			mailbox: parse_mailbox(&tag, select_params::strip_select_params(args))?,
			qresync: select_params::parse_qresync(args),
		},
		"CLOSE" => no_args(&tag, args, Command::Close)?,
		"UNSELECT" => no_args(&tag, args, Command::Unselect)?,
		"GETQUOTAROOT" => Command::GetQuotaRoot {
			mailbox: parse_mailbox(&tag, args)?,
		},
		"GETQUOTA" => {
			let trimmed = args.trim();
			if trimmed.is_empty() {
				return Err(ParseError::BadArguments(tag));
			}
			Command::GetQuota {
				root: trimmed.trim_matches('"').to_string(),
			}
		}
		"ENABLE" => {
			let capabilities: Vec<String> = args
				.split_ascii_whitespace()
				.map(|c| c.to_ascii_uppercase())
				.collect();
			if capabilities.is_empty() {
				return Err(ParseError::BadArguments(tag));
			}
			Command::Enable { capabilities }
		}
		"CREATE" => Command::Create {
			mailbox: parse_mailbox(&tag, args)?,
		},
		"DELETE" => Command::Delete {
			mailbox: parse_mailbox(&tag, args)?,
		},
		"RENAME" => {
			let bad = || ParseError::BadArguments(tag.clone());
			let (from, rest) = parse_astring(args).ok_or_else(bad)?;
			let (to, rest) = parse_astring(rest).ok_or_else(bad)?;
			if !rest.trim().is_empty() || from.is_empty() || to.is_empty() {
				return Err(bad());
			}
			Command::Rename { from, to }
		}
		"EXPUNGE" => no_args(&tag, args, Command::Expunge)?,
		"IDLE" => no_args(&tag, args, Command::Idle)?,
		"APPEND" => super::literal::parse_append(&tag, args, append_limit)?,
		"REPLACE" => super::literal::parse_replace(&tag, args, false, append_limit)?,
		"FETCH" => parse_fetch(&tag, args, false)?,
		"STORE" => super::store::parse_store(&tag, args, false)?,
		"COPY" => parse_copy(&tag, args, false, false)?,
		"MOVE" => parse_copy(&tag, args, false, true)?,
		"SEARCH" => super::search::parse_search(&tag, args, false)?,
		"ESEARCH" => super::search::parse_esearch(&tag, args)?,
		"SORT" => super::search::parse_sort(&tag, args, false)?,
		"THREAD" => super::search::parse_thread(&tag, args, false)?,
		"STATUS" => super::status::parse_status(&tag, args)?,
		"GETACL" | "SETACL" | "DELETEACL" | "LISTRIGHTS" | "MYRIGHTS" => {
			super::acl::parse(verb.to_ascii_uppercase().as_str(), &tag, args)?
		}
		"GETMETADATA" => super::metadata::parse_get(&tag, args)?,
		"SETMETADATA" => super::metadata::parse_set(&tag, args)?,
		"NOTIFY" => super::notify::parse_notify(&tag, args)?,
		"SUBSCRIBE" => Command::Subscribe {
			mailbox: parse_mailbox(&tag, args)?,
		},
		"UNSUBSCRIBE" => Command::Unsubscribe {
			mailbox: parse_mailbox(&tag, args)?,
		},
		"LSUB" => {
			let (reference, rest) =
				parse_astring(args).ok_or_else(|| ParseError::BadArguments(tag.clone()))?;
			let (pattern, rest) =
				parse_astring(rest).ok_or_else(|| ParseError::BadArguments(tag.clone()))?;
			if !rest.trim().is_empty() {
				return Err(ParseError::BadArguments(tag));
			}
			Command::Lsub { reference, pattern }
		}
		"UID" => {
			let (sub, sub_args) = args
				.split_once(' ')
				.ok_or_else(|| ParseError::BadArguments(tag.clone()))?;
			if sub.eq_ignore_ascii_case("FETCH") {
				parse_fetch(&tag, sub_args, true)?
			} else if sub.eq_ignore_ascii_case("STORE") {
				super::store::parse_store(&tag, sub_args, true)?
			} else if sub.eq_ignore_ascii_case("COPY") {
				parse_copy(&tag, sub_args, true, false)?
			} else if sub.eq_ignore_ascii_case("MOVE") {
				parse_copy(&tag, sub_args, true, true)?
			} else if sub.eq_ignore_ascii_case("SEARCH") {
				super::search::parse_search(&tag, sub_args, true)?
			} else if sub.eq_ignore_ascii_case("SORT") {
				super::search::parse_sort(&tag, sub_args, true)?
			} else if sub.eq_ignore_ascii_case("THREAD") {
				super::search::parse_thread(&tag, sub_args, true)?
			} else if sub.eq_ignore_ascii_case("REPLACE") {
				super::literal::parse_replace(&tag, sub_args, true, append_limit)?
			} else if sub.eq_ignore_ascii_case("EXPUNGE") {
				let sequence = super::parse_sequence_set(sub_args)
					.ok_or_else(|| ParseError::BadArguments(tag.clone()))?;
				Command::UidExpunge { sequence }
			} else {
				return Err(ParseError::Unknown(tag));
			}
		}
		_ => return Err(ParseError::Unknown(tag)),
	};
	Ok(Tagged { tag, command })
}

fn no_args(tag: &str, args: &str, command: Command) -> Result<Command, ParseError> {
	if args.is_empty() {
		Ok(command)
	} else {
		Err(ParseError::BadArguments(tag.to_string()))
	}
}

/// An astring: quoted string or bare atom. A literal reaches this parser
/// already written as a quoted string, see `session::commands::literal_args`.
pub(super) fn parse_astring(input: &str) -> Option<(String, &str)> {
	let input = input.trim_start();
	if let Some(rest) = input.strip_prefix('"') {
		let mut value = String::new();
		let mut chars = rest.char_indices();
		while let Some((index, c)) = chars.next() {
			match c {
				'\\' => {
					let (_, escaped) = chars.next()?;
					value.push(escaped);
				}
				'"' => return Some((value, &rest[index + 1..])),
				_ => value.push(c),
			}
		}
		None
	} else {
		let end = input.find(' ').unwrap_or(input.len());
		if end == 0 {
			return None;
		}
		Some((input[..end].to_string(), &input[end..]))
	}
}

fn parse_mailbox(tag: &str, args: &str) -> Result<String, ParseError> {
	let bad = || ParseError::BadArguments(tag.to_string());
	let (mailbox, rest) = parse_astring(args).ok_or_else(bad)?;
	if !rest.trim().is_empty() || mailbox.is_empty() {
		return Err(bad());
	}
	Ok(mailbox)
}

fn parse_copy(
	tag: &str,
	args: &str,
	uid: bool,
	remove_source: bool,
) -> Result<Command, ParseError> {
	let bad = || ParseError::BadArguments(tag.to_string());
	let (sequence_text, mailbox_text) = args.split_once(' ').ok_or_else(bad)?;
	let sequence = parse_sequence_set(sequence_text).ok_or_else(bad)?;
	let (mailbox, rest) = parse_astring(mailbox_text).ok_or_else(bad)?;
	if !rest.trim().is_empty() || mailbox.is_empty() {
		return Err(bad());
	}
	Ok(Command::Copy {
		sequence,
		mailbox,
		uid,
		remove_source,
	})
}
