//! The protocols an app password may be limited to. What it opens is this list
//! and the account's `allowed_protocols` together: each only narrows.

use crate::config::Protocol;

/// The protocols that submit mail, which `send-only` stands for.
pub const SEND_ONLY: [Protocol; 3] = [Protocol::Smtp, Protocol::Submission, Protocol::Submissions];

/// The protocols a mail client signs in with to send. `smtp` is not one: it
/// opens only port 25 with TLS.
pub const SIGNS_IN_TO_SEND: [Protocol; 2] = [Protocol::Submission, Protocol::Submissions];

/// Every protocol by the name `app_passwords.toml` and the listings give it.
static NAMED: [(&str, Protocol); 9] = [
	("smtp", Protocol::Smtp),
	("submission", Protocol::Submission),
	("submissions", Protocol::Submissions),
	("imap", Protocol::Imap),
	("imaps", Protocol::Imaps),
	("pop3s", Protocol::Pop3s),
	("manage-sieve", Protocol::ManageSieve),
	("web-dav", Protocol::WebDav),
	("api", Protocol::Api),
];

/// The name of `protocol`, as it is read and written here.
pub fn name(protocol: Protocol) -> &'static str {
	NAMED
		.iter()
		.find(|(_, named)| *named == protocol)
		.map_or_else(|| protocol.as_str(), |(name, _)| *name)
}

/// [`parse`] of a comma-separated list, the form the command takes.
pub fn parse_list(raw: &str) -> Result<Option<Vec<Protocol>>, String> {
	if raw.trim().is_empty() {
		return parse(std::iter::empty());
	}
	parse(raw.split(','))
}

/// Read the names of a restriction. `Ok(None)` is `all`, no restriction. An
/// empty list, an unknown name, `all` beside other names and `api` beside
/// `send-only` are refused.
pub fn parse<'a>(
	entries: impl IntoIterator<Item = &'a str>,
) -> Result<Option<Vec<Protocol>>, String> {
	let entries: Vec<String> = entries
		.into_iter()
		.map(|entry| entry.trim().to_ascii_lowercase())
		.collect();
	if entries.is_empty() {
		return Err(format!("the protocol list is empty (expected {})", valid()));
	}
	if entries.len() == 1 && entries[0] == "all" {
		return Ok(None);
	}
	let send_only = entries.iter().any(|entry| entry == "send-only");
	let mut list = Vec::new();
	for entry in &entries {
		let named: &[Protocol] = match entry.as_str() {
			"send-only" => &SEND_ONLY,
			"all" => return Err("`all` stands alone, not beside other names".to_string()),
			"managesieve" => &[Protocol::ManageSieve],
			"webdav" => &[Protocol::WebDav],
			other => match NAMED.iter().find(|(name, _)| *name == other) {
				Some((_, protocol)) => std::slice::from_ref(protocol),
				None => {
					return Err(format!("unknown protocol {other:?} (expected {})", valid()));
				}
			},
		};
		for protocol in named {
			if !list.contains(protocol) {
				list.push(*protocol);
			}
		}
	}
	if send_only && list.contains(&Protocol::Api) {
		return Err("`api` cannot be combined with `send-only`".to_string());
	}
	Ok(Some(list))
}

/// What to tell whoever restricts an app password of `account` to `list`:
/// each named protocol it cannot open, by the account's own list (`allowed`)
/// or because app passwords never open it. The restriction is still accepted,
/// since the account's list can change later.
pub fn warnings(
	account: &str,
	list: &[Protocol],
	allowed: impl Fn(Protocol) -> bool,
) -> Vec<String> {
	list.iter()
		.filter_map(|&protocol| match protocol {
			// `send-only` names it beside the two that do sign in, which is
			// nothing to warn about.
			Protocol::Smtp => (!list.iter().any(|named| SIGNS_IN_TO_SEND.contains(named))).then(|| {
				"`smtp` opens only port 25 with TLS, which sends at once".to_string()
			}),
			Protocol::Api => Some("app passwords never open the `api` protocol".to_string()),
			other => (!allowed(other)).then(|| {
				format!(
					"account {account} may not use `{}`: the app password opens it only once the account's own list allows it",
					name(other)
				)
			}),
		})
		.collect()
}

/// The names a list may hold, for a refusal.
fn valid() -> String {
	let names: Vec<&str> = NAMED.iter().map(|(name, _)| *name).collect();
	format!("{}, send-only or all", names.join(", "))
}
