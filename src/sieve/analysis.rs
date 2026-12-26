//! What can be said about a parsed script without running it: the walks that
//! the upload check uses to refuse what the interpreter would refuse to run.
//!
//! Scripts nest at most [`super::parser::MAX_NESTING_DEPTH`] deep, but every
//! walk here keeps its own stack anyway, so none of them depends on that.

use super::ast::{Argument, Command, Test};
use super::compare::{MAX_PATTERN_CHARS, MAX_WILDCARDS, positional_groups};
use super::date::signed_offset;
use super::interp::has_tag;
use super::support;
use super::vars::modifiers;

/// Call `action` on every action command and `test` on every test of
/// `commands`, at any depth.
pub fn walk<'a>(
	commands: &'a [Command],
	mut action: impl FnMut(&'a str, &'a [Argument]),
	mut test: impl FnMut(&'a Test),
) {
	let mut blocks: Vec<&[Command]> = vec![commands];
	let mut tests: Vec<&Test> = Vec::new();
	while let Some(block) = blocks.pop() {
		for command in block {
			match command {
				Command::Action { name, args } => action(name, args),
				Command::If(conditional) => {
					for branch in &conditional.branches {
						tests.push(&branch.test);
						blocks.push(&branch.body);
					}
					blocks.extend(conditional.otherwise.as_deref());
				}
			}
		}
		while let Some(next) = tests.pop() {
			test(next);
			tests.extend(&next.children);
		}
	}
}

/// Whether the script names or tags something the interpreter does not run,
/// gives a comparator it does not run or none, gives a flag list in a form it
/// does not run (a variable name before the flags, for `setflag`, `addflag`,
/// `removeflag` and `hasflag`), or gives a test the wrong number or type of
/// positional arguments (`string`, `header`, `address` and `envelope` need a
/// names group and a key list; `date` a header name, a date part and a key
/// list; `currentdate` a date part and a key list; `body` a key list; `size`
/// a number and one of `:over` and `:under`). Such a test would be false, and
/// `not` would turn it into a discard, and a `set` whose modifiers clash. The
/// upload check refuses such a script. A stored one is run as unsure of its
/// tests (see [`unsupported_for_run`]).
pub fn unsupported(commands: &[Command]) -> bool {
	scan(commands, true)
}

/// As [`unsupported`], but an action tag the interpreter does not read does
/// not count: a stored script runs without it, as it did before the upload
/// check refused such tags (see [`ignored_action_tags`]).
pub fn unsupported_for_run(commands: &[Command]) -> bool {
	scan(commands, false)
}

/// Whether the script uses the variables extension: it requires `variables`,
/// or it sets a variable. Only such a script expands `${...}` in its tests.
pub fn uses_variables(commands: &[Command]) -> bool {
	let mut found = false;
	walk(
		commands,
		|name, args| {
			found |= name == "set"
				|| (name == "require"
					&& args.iter().any(|arg| match arg {
						Argument::Str(s) => s.eq_ignore_ascii_case("variables"),
						Argument::StrList(list) => {
							list.iter().any(|s| s.eq_ignore_ascii_case("variables"))
						}
						_ => false,
					}));
		},
		|_| {},
	);
	found
}

/// The action tags the interpreter does not read, each once, in script order.
pub fn ignored_action_tags(commands: &[Command]) -> Vec<String> {
	let mut tags: Vec<String> = Vec::new();
	walk(
		commands,
		|name, args| {
			for arg in args {
				if let Argument::Tag(tag) = arg
					&& !support::tag_supported(name, tag)
					&& !tags.contains(tag)
				{
					tags.push(tag.clone());
				}
			}
		},
		|_| {},
	);
	tags
}

fn scan(commands: &[Command], action_tags: bool) -> bool {
	let mut bad_action = false;
	let mut bad_test = false;
	walk(
		commands,
		|name, args| {
			let flags_form = matches!(name, "setflag" | "addflag" | "removeflag")
				&& positional_groups(args).len() != 1;
			let clashing_set = name == "set" && modifiers::of(args).is_none();
			let unknown_tag = action_tags
				&& args.iter().any(
					|arg| matches!(arg, Argument::Tag(tag) if !support::tag_supported(name, tag)),
				);
			bad_action |= !support::known_action(name) || flags_form || clashing_set || unknown_tag;
		},
		|test| {
			let groups = positional_groups(&test.args);
			let wrong_arguments = match test.name.as_str() {
				"true" | "false" => !test.args.is_empty() || !test.children.is_empty(),
				"not" => test.children.len() != 1 || !test.args.is_empty(),
				"allof" | "anyof" => test.children.is_empty() || !test.args.is_empty(),
				"exists" | "mailboxexists" => groups.is_empty(),
				"string" | "header" | "address" | "envelope" => groups.len() < 2,
				// The header name and the date part are one string each; the
				// keys are a string or a list.
				"date" => {
					groups.len() < 3
						|| groups[0].len() != 1
						|| groups[1].len() != 1
						|| !part_ok(&groups[1][0])
				}
				"currentdate" => {
					groups.len() < 2 || groups[0].len() != 1 || !part_ok(&groups[0][0])
				}
				"body" => groups.is_empty(),
				"size" => !size_form(&test.args),
				"hasflag" => groups.len() != 1,
				_ => false,
			};
			// A number is an argument of `size` only; anywhere else the test
			// would read the script differently from what it says.
			let number_elsewhere = test.name != "size"
				&& test
					.args
					.iter()
					.any(|arg| matches!(arg, Argument::Number(_)));
			bad_test |= !support::known_test(&test.name)
				|| wrong_arguments
				|| number_elsewhere
				|| zone_problem(&test.args)
				|| comparator_problem(&test.args)
				|| test.args.iter().any(
					|arg| matches!(arg, Argument::Tag(tag) if !support::tag_supported(&test.name, tag)),
				);
		},
	);
	bad_action || bad_test
}

/// Whether a date-part given as a constant is one the interpreter reads. A part
/// built from a variable is only known when the script runs, and is judged then.
fn part_ok(part: &str) -> bool {
	part.contains("${") || super::date::is_part(part)
}

/// Whether a `:zone` in `args` has no offset after it (`+hhmm` or `-hhmm`), or
/// comes with `:originalzone`, which it may not. A zone a variable makes is
/// judged when the script runs.
fn zone_problem(args: &[Argument]) -> bool {
	let has = |name: &str| {
		args.iter()
			.any(|arg| matches!(arg, Argument::Tag(tag) if tag == name))
	};
	if has("zone") && has("originalzone") {
		return true;
	}
	args.iter().enumerate().any(|(at, arg)| {
		matches!(arg, Argument::Tag(tag) if tag == "zone")
			&& !matches!(args.get(at + 1), Some(Argument::Str(text))
				if text.contains("${") || signed_offset(text).is_some())
	})
}

/// Whether `size` has exactly one number and exactly one of `:over` and
/// `:under`: any other form is false whatever the message is.
fn size_form(args: &[Argument]) -> bool {
	let numbers = args
		.iter()
		.filter(|arg| matches!(arg, Argument::Number(_)))
		.count();
	numbers == 1 && has_tag(args, "over") != has_tag(args, "under")
}

/// Whether a `:comparator` in `args` has no name after it, or names a comparator
/// the interpreter does not run.
fn comparator_problem(args: &[Argument]) -> bool {
	args.iter().enumerate().any(|(at, arg)| {
		matches!(arg, Argument::Tag(tag) if tag == "comparator")
			&& !matches!(args.get(at + 1), Some(Argument::Str(name)) if support::comparator_supported(name))
	})
}

/// The first `:matches` key a script holds that the matcher would refuse
/// (too long, or with too many wildcards), as a reason for the upload check.
/// A key built from variables is not known until the script runs, and the
/// matcher refuses it then.
pub fn pattern_problem(commands: &[Command]) -> Option<String> {
	let mut problem = None;
	walk(
		commands,
		|_, _| {},
		|test| {
			if problem.is_some()
				|| !test
					.args
					.iter()
					.any(|a| matches!(a, Argument::Tag(t) if t == "matches"))
			{
				return;
			}
			for key in test.args.iter().flat_map(|arg| match arg {
				Argument::Str(s) => vec![s.as_str()],
				Argument::StrList(list) => list.iter().map(String::as_str).collect(),
				_ => Vec::new(),
			}) {
				let wildcards = key.chars().filter(|c| matches!(c, '*' | '?')).count();
				if key.chars().count() > MAX_PATTERN_CHARS {
					problem = Some(format!(
						"a :matches key is longer than {MAX_PATTERN_CHARS} characters"
					));
					return;
				}
				if wildcards > MAX_WILDCARDS {
					problem = Some(format!(
						"a :matches key has more than {MAX_WILDCARDS} wildcards"
					));
					return;
				}
			}
		},
	);
	problem
}

/// Whether running the script can make the server send mail: a `redirect`
/// forwards the message, `vacation` answers it, `reject` and `ereject`
/// bounce it. A script that does none of these only files, flags or drops
/// what it is given. Text that is not a script sends nothing (the upload
/// check refuses it).
pub fn sends_mail(script: &str) -> bool {
	let Ok(tokens) = super::lexer::tokenize(script) else {
		return false;
	};
	let Ok(commands) = super::parser::parse(&tokens) else {
		return false;
	};
	let mut sends = false;
	walk(
		&commands,
		|name, _| {
			// Identifiers are not case-sensitive (RFC 5228 section 2.1).
			sends |= ["redirect", "vacation", "reject", "ereject"]
				.iter()
				.any(|action| name.eq_ignore_ascii_case(action));
		},
		|_| {},
	);
	sends
}
