//! Limit constants the scan finds that have no row, each with its reason.

/// Constants that are not a row of their own, each with the reason. The
/// first group backs an adjustable key (its default or its ceiling), which
/// the key's own row already shows.
pub(super) const NOT_A_ROW: &[(&str, &str)] = &[
	(
		"smtp::session::MAX_MESSAGE_SIZE",
		"the default of the adjustable max-message-size",
	),
	(
		"smtp::session::MIN_MESSAGE_SIZE",
		"the MUST floor of the adjustable max-message-size",
	),
	(
		"smtp::session::MIN_MAX_RECIPIENTS",
		"the MUST floor of the adjustable max-recipients",
	),
	(
		"smtp::session::MAX_MAX_RECIPIENTS",
		"the ceiling of the adjustable max-recipients",
	),
	(
		"smtp::server::MAX_CONNECTIONS",
		"the protocol default of max-connections-per-listener",
	),
	(
		"smtp::server::MAX_CONNECTIONS_PER_IP",
		"the default of the adjustable max-connections-per-ip",
	),
	(
		"pop3::server::MAX_CONNECTIONS",
		"the protocol default of max-connections-per-listener",
	),
	(
		"imap::server::MAX_CONNECTIONS",
		"the protocol default of max-connections-per-listener",
	),
	(
		"managesieve::server::MAX_CONNECTIONS",
		"the protocol default of max-connections-per-listener",
	),
	(
		"pop3::log_gate::MAX_KEYS",
		"internal: how many log notices are remembered",
	),
	(
		"smtp::scram::SALT_LEN",
		"internal: the salt of a stored SCRAM credential",
	),
	(
		"smtp::scram::SCRAM_ITERATIONS",
		"internal: the work factor of a stored SCRAM credential",
	),
	(
		"smtp::memory_budget::DEFAULT_BUDGET_BYTES",
		"internal: the memory budget used when none is derived",
	),
	(
		"imap::session::fetch::PREVIEW_LEN",
		"internal: the characters a PREVIEW fetch returns",
	),
	(
		"imap::session::state::DEFAULT_QUOTA_BYTES",
		"the default of the adjustable quota",
	),
	(
		"managesieve::store_check::MAX_SHOWN",
		"internal: the problems a script check lists",
	),
	(
		"managesieve::store_names::FILE_NAME_BYTES",
		"internal: where a name stops being its file name, the limit a client meets is managesieve-script-name-bytes",
	),
	(
		"api::jmap::state::PAYLOAD_LEN",
		"internal: the bytes of a state string, not something a client or operator sets",
	),
	(
		"api::jmap::state::LEGACY_PAYLOAD_LEN",
		"internal: the bytes of a state string minted before the epoch was a UUID, still read",
	),
	(
		"api::jmap::blob_path::NAME_LEN",
		"internal: the length of a blob file name",
	),
	(
		"api::jmap::address_tokenizer::MAX_ENCODED_WORD_LEN",
		"internal: the longest encoded word the address tokenizer decodes",
	),
	(
		"spf::evaluator::MAX_DEPTH",
		"bounded by spf-max-dns-lookups, every include costs one lookup",
	),
	(
		"smtp::memory_fit::LIMIT_DIVISOR",
		"internal: how the derived memory budget is worked out",
	),
	(
		"smtp::memory_fit::MAX_DERIVED_BUDGET",
		"internal: the ceiling of the memory budget derived from the container limit",
	),
	(
		"smtp::memory_fit::FALLBACK_LIMIT",
		"internal: the memory assumed when no container limit is found",
	),
	(
		"smtp::memory_fit::MAX_FILE_BYTES",
		"internal: the most read from a cgroup file",
	),
	(
		"smtp::memory_fit::MAX_CGROUP_DEPTH",
		"internal: how deep the cgroup tree is followed",
	),
	(
		"smtp::server::DEFAULT_MAX_CONNECTIONS_PER_IP",
		"the default of the adjustable max-connections-per-ip",
	),
	(
		"smtp::server::data_rate::DEFAULT_MIN_DATA_RATE",
		"the default of the adjustable min-data-rate",
	),
	(
		"smtp::server::session_time::DEFAULT_MAX_SESSION_TIME_SECS",
		"the default of the adjustable max-session-time",
	),
	(
		"smtp::session::DEFAULT_MAX_RECIPIENTS",
		"the default of the adjustable max-recipients",
	),
	(
		"smtp::session::junk::DEFAULT_JUNK_COMMAND_LIMIT",
		"the default of the adjustable junk-command-limit",
	),
	(
		"smtp::ratelimit::MAX_ENTRIES",
		"internal: the size of the rate limiter's table",
	),
	(
		"imap::fetch::MAX_DEPTH",
		"internal: how deep a message structure is walked",
	),
	(
		"imap::session::search_content::MAX_MIME_DEPTH",
		"internal: how deep a stored message is parsed for SEARCH",
	),
	(
		"imap::changelog::MAX_JOURNAL_BYTES",
		"internal: the largest change journal read",
	),
	(
		"imap::session::base_subject::MAX_SUBJECT",
		"internal: the subject length SORT and THREAD compare",
	),
	(
		"imap::session::thread_references::msgid::MAX_REFERENCES",
		"internal: the references THREAD follows",
	),
	(
		"imap::session::thread_references::msgid::MAX_MSGID_LEN",
		"internal: the message id length THREAD compares",
	),
	(
		"imap::command::parse::DEFAULT_APPEND_LIMIT",
		"internal: the APPENDLIMIT it advertises is the message size cap (max-message-size)",
	),
	(
		"imap::threads::keys::MAX_SAVED_REFERENCES",
		"internal: the references of one message the thread store keeps, the first, the root and the nearest ones",
	),
	(
		"imap::threads::store::MAX_CACHED",
		"internal: the accounts whose threads stay in memory",
	),
	(
		"managesieve::server::DEFAULT_MAX_LITERAL",
		"the same number as managesieve-script-size",
	),
	(
		"managesieve::store_index::MAX_INDEX_BYTES",
		"internal: the largest script index file read",
	),
	(
		"managesieve::store_names::MAX_SIDECAR_BYTES",
		"internal: the largest name file read",
	),
	(
		"sieve::key_set::MIN_KEYS",
		"internal: when a test with many keys is indexed",
	),
	(
		"sieve::key_set::MAX_KEY_BYTES",
		"internal: the memory one indexed test may take",
	),
	(
		"sieve::vacation::MAX_REFERENCES",
		"internal: the references a vacation reply carries",
	),
	(
		"api::jmap::objects::mime::MAX_MIME_DEPTH",
		"internal: how deep a stored message is parsed",
	),
	(
		"api::jmap::email_query::filter::MAX_FILTER_DEPTH",
		"internal: how deep Email/query filter operators nest",
	),
	(
		"api::jmap::email_query::filter::MAX_FILTER_NODES",
		"internal: how many conditions one Email/query filter holds",
	),
	(
		"api::jmap::email_query::filter::MAX_FILTER_TEXT_BYTES",
		"internal: the bytes of one text condition of an Email/query filter",
	),
	(
		"api::jmap::email_query::filter::MAX_TEXT_TERMS_TOTAL",
		"internal: the text terms one Email/query filter searches for",
	),
	(
		"api::jmap::email_query::filter::MAX_KEYWORD_BYTES",
		"internal: the bytes of a keyword in an Email/query filter",
	),
	(
		"api::jmap::email_query::filter::MAX_MAILBOX_BYTES",
		"internal: the bytes of a mailbox id in an Email/query filter",
	),
	(
		"api::jmap::email_query::page::MAX_SAFE_INTEGER",
		"internal: the largest integer a JMAP position or limit may carry",
	),
	(
		"api::jmap::email_query::page::MAX_ID_BYTES",
		"internal: the bytes of an anchor id in Email/query",
	),
	(
		"api::jmap::email_query::page::MAX_QUERY_LIMIT",
		"internal: the ids one Email/query page returns",
	),
	(
		"api::jmap::email_query::MAX_QUERY_RESULTS",
		"internal: the messages one Email/query may examine",
	),
	(
		"api::jmap::email_query::MAX_QUERY_MAILBOXES",
		"internal: the mailboxes one Email/query may read",
	),
	(
		"api::jmap::email_query::MAX_SEARCH_MESSAGES",
		"internal: the messages a text search of Email/query may open",
	),
	(
		"api::jmap::email_query::MAX_SEARCH_BYTES",
		"internal: the bytes a text search of Email/query may read",
	),
	(
		"api::jmap::email_query::MAX_SEARCH_HEADER_BYTES",
		"internal: the header bytes a text search of Email/query reads per message",
	),
	(
		"api::jmap::email_query::sort::MAX_COMPARATORS",
		"internal: the sort comparators of one Email/query",
	),
	(
		"api::jmap::email_query::content::MAX_TEXT_QUERY_BYTES",
		"internal: the bytes of the text searched by Email/query",
	),
	(
		"api::jmap::email_query::content::MAX_TEXT_TERMS",
		"internal: the terms of one text condition of Email/query",
	),
	(
		"api::jmap::uploads::MAX_BLOBS",
		"internal: the blob ids read ahead for one request",
	),
	(
		"api::jmap::uploads::MAX_WASTED_READS",
		"internal: reads without progress before an upload is dropped",
	),
	(
		"api::jmap::uploads::MAX_DEPTH",
		"internal: how deep a blob reference is followed",
	),
	(
		"api::jmap::sieve::sieve_script_query::MAX_COMPARATORS",
		"internal: the comparators a script query inspects",
	),
	(
		"api::jmap::email_build::parts::MAX_DEPTH",
		"internal: how deep a built message nests",
	),
	(
		"imap::threads::keys::MAX_SAVED_REFERENCES",
		"internal: the references of one message saved for threading",
	),
	(
		"imap::threads::store::MAX_CACHED",
		"internal: the accounts whose threads stay in memory",
	),
	(
		"imap::command::parse::MAX_LITERAL_COMMAND_LINE",
		"internal: worked out from imap-command-line and imap-command-literal",
	),
	(
		"api::jmap::objects::mime::values::MAX_BODY_OCTETS_PER_CALL",
		"described under JMAP bounds in docs/limits.md",
	),
	(
		"api::jmap::push_subscription::MAX_SUBSCRIPTION_BYTES",
		"described under JMAP bounds in docs/limits.md",
	),
	(
		"spf::evaluator::MAX_DOMAIN_OCTETS",
		"internal: where an expanded SPF domain is cut, the length of any domain name",
	),
	(
		"util::header::MAX_HEADER_VALUE_LEN",
		"internal: caps a sanitised header value so one input cannot inflate a line",
	),
	(
		"api::jmap::websocket::bounds::CLOSE_SEND_LIMIT",
		"internal: how long a close frame may take to leave a socket that does not read",
	),
];
