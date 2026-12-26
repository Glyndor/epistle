//! The commands, tests and tags the interpreter runs. A script that names
//! anything else is refused when it is stored (see `parser::parse_checked`),
//! and a script stored before that keeps its messages: the run treats it as
//! unsure, and never discards or rejects a message on it (see
//! `analysis::unsupported_for_run`). Its redirects, replies and fileinto run as
//! they did in 0.19.0. Names and tags are lower case here: the lexer folds them.

/// Whether the interpreter runs the action `name` (`require` declares
/// extensions and runs nothing).
pub fn known_action(name: &str) -> bool {
	matches!(
		name,
		"require"
			| "keep"
			| "discard"
			| "reject"
			| "ereject"
			| "set"
			| "vacation"
			| "fileinto"
			| "redirect"
			| "stop"
			| "setflag"
			| "addflag"
			| "removeflag"
	)
}

/// Whether the interpreter runs the test `name`.
pub fn known_test(name: &str) -> bool {
	matches!(
		name,
		"true"
			| "false"
			| "not"
			| "allof"
			| "anyof"
			| "exists"
			| "header"
			| "address"
			| "envelope"
			| "body"
			| "size"
			| "date"
			| "currentdate"
			| "mailboxexists"
			| "string"
			| "hasflag"
	)
}

/// Whether the interpreter reads the tag `tag` written after the action or
/// test `owner`. A tag it does not read is not ignored: the script would mean
/// something else than it says.
pub fn tag_supported(owner: &str, tag: &str) -> bool {
	let tags: &[&str] = match owner {
		"header" | "string" | "hasflag" => {
			&["is", "contains", "matches", "comparator", "count", "value"]
		}
		"date" | "currentdate" => &[
			"is",
			"contains",
			"matches",
			"comparator",
			"count",
			"value",
			"zone",
			"originalzone",
		],
		"address" | "envelope" => &[
			"is",
			"contains",
			"matches",
			"comparator",
			"count",
			"value",
			"localpart",
			"domain",
			"all",
			"user",
			"detail",
		],
		"body" => &["is", "contains", "matches", "comparator", "raw", "text"],
		"size" => &["over", "under"],
		"fileinto" => &["create", "copy", "flags"],
		"keep" => &["flags"],
		"set" => &[
			"lower",
			"upper",
			"lowerfirst",
			"upperfirst",
			"quotewildcard",
			"length",
		],
		"redirect" => &["copy"],
		"vacation" => &["days", "subject", "from", "handle", "addresses", "mime"],
		_ => &[],
	};
	tags.contains(&tag)
}

/// Whether the interpreter runs the comparator `name`, in any letter case.
/// Any other name would fall back to `i;ascii-casemap`, so it is refused.
pub fn comparator_supported(name: &str) -> bool {
	super::compare::COMPARATORS
		.iter()
		.any(|known| known.eq_ignore_ascii_case(name))
}
