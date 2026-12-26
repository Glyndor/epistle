//! The limits the server hard-codes and a client can run into: line and
//! address lengths, idle timers, the JMAP request limits the Session
//! advertises, the script limits of ManageSieve, the abuse guards of each
//! protocol.
//!
//! A number is read from the constant the code enforces, never copied, and
//! the row remembers the path of that constant. A test walks the source of
//! the protocol modules and fails on a limit constant that is neither a row
//! here nor excused with a reason, so a new one cannot slip in unlisted.
//! `class` says how strongly a standard ties the limit: a MUST (below it the
//! server is broken), a SHOULD (the usual minimum, which a client may rely
//! on), or a bound of epistle's own.

use super::catalog::{Class, FixedEntry, FixedValue};

/// A row whose value is the integer constant at `$source`.
macro_rules! number {
	($name:literal, $source:path, $unit:literal, $class:ident, $reference:literal) => {
		FixedEntry {
			name: $name,
			value: FixedValue::Number($source as u64),
			unit: $unit,
			class: Class::$class,
			reference: $reference,
			source: stringify!($source),
		}
	};
}

/// A row of epistle's own with no standard behind it, in one line.
macro_rules! own {
	($name:literal, $source:path, $unit:literal) => {
		number!($name, $source, $unit, Own, "no standard mandate")
	};
}

/// A row whose value is the `Duration` constant at `$source`, in seconds.
macro_rules! seconds {
	($name:literal, $source:path, $unit:literal, $class:ident, $reference:literal) => {
		FixedEntry {
			name: $name,
			value: FixedValue::Number($source.as_secs()),
			unit: $unit,
			class: Class::$class,
			reference: $reference,
			source: stringify!($source),
		}
	};
}

/// Every hard-coded limit, in the order `show` prints them after the
/// adjustable keys. `limits set` has no path to change any of them.
pub(super) const CORE: &[FixedEntry] = &[
	number!(
		"smtp-line-length",
		crate::smtp::line::MAX_LINE_LENGTH,
		"octets",
		Must,
		"RFC 5321 §4.5.3.1.6 (998 octets excl. CRLF; 1000 incl. CRLF)"
	),
	number!(
		"smtp-command-line",
		crate::smtp::command::MAX_COMMAND_LINE,
		"octets",
		Must,
		"RFC 5321 §4.5.3.1.4 (at least 512 octets incl. CRLF; 512 are accepted excl. CRLF)"
	),
	seconds!(
		"smtp-command-minimum-timeout",
		crate::smtp::server::COMMAND_TIMEOUT,
		"seconds",
		Should,
		"RFC 5321 §4.5.3.2.7 (a timeout of at least 5 minutes)"
	),
	FixedEntry {
		name: "smtp-never-bounce-a-bounce",
		value: FixedValue::Text("true"),
		unit: "boolean",
		class: Class::Must,
		reference: "RFC 5321 §3.6.3 (no notification about a notification)",
		source: "",
	},
	number!(
		"smtp-address-length",
		crate::util::validation::MAX_ADDRESS,
		"octets",
		Must,
		"RFC 5321 §4.5.3.1.3 (path of 256 octets with the angle brackets)"
	),
	number!(
		"smtp-local-part-length",
		crate::util::validation::MAX_LOCAL_PART,
		"octets",
		Must,
		"RFC 5321 §4.5.3.1.1 (local part of 64 octets)"
	),
	number!(
		"smtp-domain-length",
		crate::util::validation::MAX_DOMAIN,
		"octets",
		Must,
		"RFC 5321 §4.5.3.1.2 and RFC 1035 §2.3.4 (255 octets on the wire, 253 as written)"
	),
	number!(
		"smtp-domain-label-length",
		crate::util::validation::MAX_LABEL,
		"octets",
		Must,
		"RFC 1035 §2.3.4 (labels of 63 octets)"
	),
	number!(
		"smtp-received-hop-limit",
		crate::smtp::trace::RECEIVED_HOP_LIMIT,
		"count",
		Should,
		"RFC 5321 §6.3 (a Received count near 100 is a loop)"
	),
	number!(
		"smtp-header-fields",
		crate::smtp::trace::MAX_HEADER_FIELDS,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"smtp-error-streak",
		crate::smtp::server::MAX_ERROR_STREAK,
		"count",
		Own,
		"no standard mandate (consecutive error replies before the connection is dropped)"
	),
	number!(
		"pop3-command-line",
		crate::pop3::command::MAX_COMMAND_LINE,
		"octets",
		Must,
		"RFC 2449 §4 (commands of at least 255 octets)"
	),
	seconds!(
		"pop3-idle-timeout",
		crate::pop3::server::TIMEOUT,
		"seconds",
		Must,
		"RFC 1939 §3 (an inactivity timer of at least 10 minutes; before sign-in preauth-timeout bounds the session)"
	),
	number!(
		"pop3-error-streak",
		crate::pop3::server::MAX_ERROR_STREAK,
		"count",
		Own,
		"no standard mandate (consecutive -ERR replies the client earns by its own errors before the connection is dropped; a [SYS/...] reply is not counted, and the acceptance of a USER does not clear the streak because the password that follows can still be refused)"
	),
	number!(
		"pop3-unavailable-streak",
		crate::pop3::server::MAX_UNAVAILABLE_STREAK,
		"count",
		Own,
		"no standard mandate (consecutive replies for a message that cannot be read before the connection is dropped)"
	),
	number!(
		"pop3-messages-per-session",
		crate::pop3::bounds::MAX_SESSION_MESSAGES,
		"count",
		Own,
		"no standard mandate (messages a session lists; the newest when the inbox holds more)"
	),
	number!(
		"pop3-message-octets",
		crate::pop3::bounds::MAX_MESSAGE_OCTETS,
		"octets",
		Own,
		"no standard mandate (largest message a session lists and retrieves)"
	),
	number!(
		"imap-command-line",
		crate::imap::command::MAX_COMMAND_LINE,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-command-literal",
		crate::imap::command::MAX_COMMAND_LITERAL,
		"octets",
		Own,
		"no standard mandate (largest literal a command other than APPEND or REPLACE may carry)"
	),
	number!(
		"imap-command-literals",
		crate::imap::command::MAX_COMMAND_LITERALS,
		"count",
		Own,
		"no standard mandate (literals one command other than APPEND or REPLACE may carry)"
	),
	number!(
		"imap-fetch-items",
		crate::imap::command::MAX_FETCH_ITEMS,
		"count",
		Own,
		"no standard mandate (distinct data items one FETCH may name)"
	),
	number!(
		"imap-search-keys",
		crate::imap::command::MAX_SEARCH_KEYS,
		"count",
		Own,
		"no standard mandate (distinct top-level criteria one SEARCH, SORT, THREAD or ESEARCH may carry)"
	),
	number!(
		"imap-preauth-literal-octets",
		crate::imap::command::MAX_PRE_AUTH_LITERAL_OCTETS,
		"octets",
		Own,
		"no standard mandate (literal octets a connection may send before it signs in)"
	),
	seconds!(
		"imap-idle-timeout",
		crate::imap::server::DEFAULT_READ_TIMEOUT,
		"seconds",
		Must,
		"RFC 3501 §5.4 (an autologout timer of at least 30 minutes; before sign-in preauth-timeout bounds the session)"
	),
	number!(
		"imap-error-streak",
		crate::imap::server::MAX_ERROR_STREAK,
		"count",
		Own,
		"no standard mandate (consecutive BAD replies before the connection is dropped)"
	),
	number!(
		"imap-keywords-per-message",
		crate::imap::keyword::MAX_KEYWORDS_PER_MESSAGE,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-keyword-length",
		crate::imap::keyword::MAX_KEYWORD_BYTES,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-mailbox-depth",
		crate::util::mailbox_path::MAX_DEPTH,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-mailbox-name-length",
		crate::util::mailbox_path::MAX_DISK_NAME_LEN,
		"octets",
		Own,
		"no standard mandate (NAME_MAX of the common filesystems)"
	),
	number!(
		"imap-fetch-response-octets",
		crate::imap::bounds::MAX_FETCH_RESPONSE_OCTETS,
		"octets",
		Own,
		"no standard mandate (FETCH data a session builds before it answers NO [LIMIT]; the first message of an answer is sent whole, so a larger message can still be fetched alone)"
	),
	number!(
		"imap-search-depth",
		crate::imap::command::MAX_SEARCH_DEPTH,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-vanished-log-octets",
		crate::imap::vanished::MAX_LOG_OCTETS,
		"octets",
		Own,
		"no standard mandate (the expunge log of one mailbox, which answers VANISHED (EARLIER); past it the oldest entries are dropped, so a client whose last known mod-sequence is older than the oldest entry kept is told the expunges from that entry on)"
	),
	number!(
		"imap-metadata-value-octets",
		crate::imap::metadata::MAX_VALUE_OCTETS,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-metadata-entries-per-store",
		crate::imap::metadata::MAX_ENTRIES_PER_STORE,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-metadata-store-octets",
		crate::imap::metadata::MAX_STORE_OCTETS,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"imap-metadata-account-octets",
		crate::imap::metadata::MAX_ACCOUNT_OCTETS,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"managesieve-script-size",
		crate::managesieve::store::MAX_SCRIPT_BYTES,
		"octets",
		Own,
		"no standard mandate"
	),
	number!(
		"managesieve-scripts-per-account",
		crate::managesieve::store::MAX_SCRIPTS,
		"count",
		Own,
		"RFC 9661 (maxNumberScripts capability)"
	),
	number!(
		"managesieve-script-name-length",
		crate::managesieve::store::MAX_NAME_CHARS,
		"characters",
		Must,
		"RFC 5804 §1.6 (names of up to 128 characters)"
	),
	number!(
		"managesieve-script-name-bytes",
		crate::managesieve::store::MAX_NAME_BYTES,
		"octets",
		Must,
		"RFC 5804 §1.6 (128 characters take up to 512 octets)"
	),
	number!(
		"managesieve-auth-failures",
		crate::managesieve::session::MAX_AUTH_FAILURES,
		"count",
		Own,
		"no standard mandate (failed AUTHENTICATE attempts before the connection is dropped)"
	),
	seconds!(
		"managesieve-idle-timeout",
		crate::managesieve::server::TIMEOUT,
		"seconds",
		Own,
		"no standard mandate"
	),
	number!(
		"sieve-redirects",
		crate::sieve::interp::MAX_REDIRECTS,
		"count",
		Own,
		"RFC 9661 (maxNumberRedirects capability)"
	),
	number!(
		"sieve-fileinto",
		crate::sieve::interp::MAX_FILEINTO,
		"count",
		Own,
		"no standard mandate"
	),
	own!("sieve-flags", crate::sieve::interp::MAX_FLAGS, "count"),
	number!(
		"sieve-flag-length",
		crate::sieve::interp::MAX_FLAG_BYTES,
		"octets",
		Own,
		"no standard mandate (the IMAP keyword limit)"
	),
	number!(
		"sieve-nesting-depth",
		crate::sieve::parser::MAX_NESTING_DEPTH,
		"count",
		Own,
		"no standard mandate"
	),
	number!(
		"sieve-variable-length",
		crate::sieve::MAX_VAR_BYTES,
		"octets",
		Own,
		"RFC 5229 §4.1 (a server may keep as little as 4000 octets)"
	),
	number!(
		"sieve-variables-total-bytes",
		crate::sieve::MAX_VARS_TOTAL_BYTES,
		"octets",
		Own,
		"no standard mandate"
	),
	own!("sieve-variables", crate::sieve::MAX_VARS, "count"),
];

mod dav_and_guards;

pub(super) use dav_and_guards::MORE;
