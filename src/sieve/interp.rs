//! Sieve interpreter (RFC 5228 §2.10, §5): evaluate a script against a message
//! to decide where it is delivered. Unknown tests evaluate to false and unknown
//! actions are ignored. A stored script with a test it does not run is unsure:
//! it never discards or rejects a message on that, and it keeps the local copy
//! of a message it redirects. Its redirects, replies and fileinto run as they
//! did in 0.19.0. An action tag it does not read is ignored, as it was before
//! the upload check refused such tags.

use std::collections::{BTreeMap, BTreeSet};

use super::ast::{Argument, Command};
use super::compare::takes_argument;
use super::vacation::entity::Expanded;
use super::vars::modifiers;

/// The most forwards one run of a script may ask for (`maxNumberRedirects`).
pub const MAX_REDIRECTS: usize = 4;

/// The most different folders one run of a script files a message into.
pub const MAX_FILEINTO: usize = 8;

/// The delivery decision a script produces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
	/// Deliver to the inbox (explicit or implicit keep).
	pub keep: bool,
	/// Mailboxes to file into.
	pub fileinto: Vec<String>,
	/// Of `fileinto` targets, the ones that carried the `:create` tag
	/// (RFC 5490): the delivery side creates the folder if it does not
	/// exist before delivering.
	pub fileinto_creates: BTreeSet<String>,
	/// The `:flags` a `fileinto` gave (RFC 5232 section 5), by the folder it
	/// names: the copy filed there has these flags and not the run's.
	pub fileinto_flags: BTreeMap<String, Vec<String>>,
	/// Addresses to redirect to.
	pub redirects: Vec<String>,
	/// The message was explicitly discarded.
	pub discarded: bool,
	/// IMAP flags set on the delivered message (imap4flags, RFC 5232).
	pub flags: Vec<String>,
	/// The `:flags` the `keep` gave (RFC 5232 section 5), when it gave some: the
	/// kept copy has these flags and not the run's.
	pub keep_flags: Option<Vec<String>>,
	/// The message was rejected (reject/ereject, RFC 5429): the reason is
	/// bounced to the sender and the message is not delivered.
	pub reject: Option<String>,
	/// A `vacation` autoresponse to send in addition to normal delivery
	/// (RFC 5230), subject to the caller's suppression and dedup rules.
	pub vacation: Option<VacationRequest>,
	/// The run spent more than it may (steps, matching work, memory, see
	/// the run budget) and was abandoned: the message is only kept.
	pub aborted: bool,
	/// A test looked at less than the whole message: a body past the first
	/// mebibyte, or more headers than a lookup visits. The run went on with
	/// what it saw.
	pub inspection_truncated: bool,
	/// A `:matches` key was over the length or wildcard caps, and its test
	/// was taken as false.
	pub pattern_over_caps: bool,
	/// What an aborted run had decided to send and the server dropped: an
	/// incomplete run never originates mail.
	pub dropped: Dropped,
	/// How many different `redirect` addresses came after the limit and were
	/// not forwarded to, for the delivery to log.
	pub redirects_over_limit: usize,
	/// How many `fileinto` named a ninth or later different folder and were
	/// not carried out.
	pub fileinto_over_limit: usize,
}

/// The external effects an aborted run had asked for and did not get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dropped {
	/// `redirect` addresses.
	pub redirects: usize,
	/// A `reject` or `ereject`.
	pub reject: bool,
	/// A `vacation`.
	pub vacation: bool,
}

impl Dropped {
	/// Whether anything outward was dropped.
	pub fn any(&self) -> bool {
		self.redirects > 0 || self.reject || self.vacation
	}
}

/// Which actions cancelled the implicit keep: a decision about where the
/// message goes (`discard`, `fileinto`), or an effect outward (`redirect`,
/// `reject`). A run that stops early keeps only the first kind.
#[derive(Default)]
struct Cancel {
	local: bool,
	external: bool,
}

/// A parsed `vacation` action (RFC 5230). The caller decides whether to send.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VacationRequest {
	/// The reply body (`:reason`, the positional argument).
	pub reason: String,
	/// An explicit `:subject`, else derived from the original.
	pub subject: Option<String>,
	/// An explicit `:from`, else the responding user's address.
	pub from: Option<String>,
	/// At most one reply per sender per this many days (`:days`, default 7).
	pub days: u64,
	/// The reason is a MIME entity (`:mime`, RFC 5230 section 4.2): its kept
	/// header fields, and the body, which is then `reason`.
	pub entity: Option<super::vacation::entity::Entity>,
}

pub use super::message::Message;

/// Run a parsed script against a message and return the delivery outcome.
///
/// A run that spends more than it may (the step and work ceilings of the
/// run's `Env`) stops where it is,
/// as a `stop` would, with this rule. What it had decided about where the
/// message goes (`discard`, `fileinto`, `keep`, flags) stays decided, so that
/// the size of a message cannot undo a user's `discard`. What it had asked to
/// send outward (`redirect`, `reject`, `vacation`) is dropped, since an
/// incomplete run never originates mail; and when anything outward was lost,
/// no `discard` stands and the message is kept, because a run cannot both
/// lose the forward and suppress the delivery. A message nothing local was
/// decided about is kept. `aborted` and `dropped` say so, for the log.
pub fn evaluate(script: &[Command], message: &Message) -> Outcome {
	let mut outcome = Outcome::default();
	let mut cancel = Cancel::default();
	let mut env = Env::default();
	env.set_uses_variables(super::analysis::uses_variables(script));
	// A script stored before the upload check refused its unsupported tests
	// never discards or rejects a message on them: the run is unsure of those
	// decisions. An action tag it does not read is ignored, and logged once.
	if super::analysis::unsupported_for_run(script) {
		env.note_unsupported();
	}
	let ignored = super::analysis::ignored_action_tags(script);
	if !ignored.is_empty() {
		tracing::warn!(
			tags = ?ignored,
			"a stored Sieve script has action tags the interpreter does not read; they are ignored"
		);
	}
	run(script, message, &mut outcome, &mut cancel, &mut env);
	outcome.aborted = env.exhausted();
	outcome.inspection_truncated = env.truncated();
	outcome.pattern_over_caps = env.pattern_over_caps();
	if outcome.aborted {
		outcome.dropped = Dropped {
			redirects: outcome.redirects.len(),
			reject: outcome.reject.is_some(),
			vacation: outcome.vacation.is_some(),
		};
		if outcome.dropped.any() {
			// An incomplete run never sends, and it cannot both let the
			// forward go and suppress the delivery: with something outward
			// lost, no `discard` stands, and the message is kept.
			outcome.redirects.clear();
			outcome.reject = None;
			outcome.vacation = None;
			outcome.discarded = false;
			outcome.keep = true;
			return outcome;
		}
	}
	// Implicit keep applies unless an action cancelled it.
	if !(cancel.local || cancel.external) {
		outcome.keep = true;
	}
	outcome
}

use super::env::Env;

/// Returns true if a `stop` was executed (halts further commands).
fn run(
	commands: &[Command],
	message: &Message,
	outcome: &mut Outcome,
	cancel: &mut Cancel,
	vars: &mut Env,
) -> bool {
	for command in commands {
		if !vars.step() {
			return true;
		}
		match command {
			Command::Action { name, args } => {
				// `set` expands its own value. `vacation` expands its parts after
				// the `:mime` parse (see `parse_vacation`). Other actions expand per
				// argument (see `expand_action_args`).
				let expanded = (name.as_str() != "set" && name.as_str() != "vacation")
					.then(|| expand_action_args(name, args, vars));
				let args: &[Argument] = expanded.as_deref().unwrap_or(args.as_slice());
				if vars.exhausted() {
					return true;
				}
				match name.as_str() {
					"keep" => {
						outcome.keep = true;
						if let Some(flags) = tagged_flags(args) {
							if !vars.charge(flags.iter().map(|f| f.len() as u64 + 8).sum()) {
								return true;
							}
							outcome.keep_flags = Some(flags);
						}
					}
					"discard" => {
						// After a key over the caps made a test false, which `not`
						// or `else` can turn into the branch that loses mail, the
						// run cannot be trusted to mean what its author wrote: it
						// keeps the message instead of discarding it. What it
						// decided before that point stands.
						if vars.unsure() {
							outcome.keep = true;
						} else {
							outcome.discarded = true;
							cancel.local = true;
						}
					}
					// reject / ereject (RFC 5429): refuse + bounce; cancels keep.
					"reject" | "ereject" => {
						if vars.unsure() {
							// As `discard`: no bounce is sent for a message the run
							// may be wrong about, and it is kept.
							outcome.keep = true;
						} else if let Some(reason) = first_str(args) {
							outcome.reject = Some(reason);
							cancel.external = true;
						}
					}
					// set (RFC 5229): store a variable for later `${name}` expansion.
					"set" => {
						let strings = strings(args);
						if let [name, value, ..] = strings.as_slice() {
							let value = vars.expand(value);
							if vars.exhausted() {
								return true;
							}
							// Modifiers clash only in a script the upload check refuses:
							// a stored one keeps the variable as it was.
							if let Some(modifiers) = modifiers::of(args) {
								vars.set(name, &modifiers::apply_all(&modifiers, &value));
							}
						}
					}
					// vacation (RFC 5230): autoresponse alongside normal delivery
					// (does not cancel the implicit keep).
					"vacation" => {
						// A run that may be wrong about the message (a `:matches` key
						// over the caps) sends no reply for it.
						if vars.pattern_over_caps() {
							outcome.keep = true;
						} else {
							let request = parse_vacation(args, vars);
							if vars.exhausted() {
								return true;
							}
							outcome.vacation = request;
						}
					}
					"fileinto" => {
						if let Some(folder) = first_str(args) {
							let flags = tagged_flags(args);
							if let Some(flags) = &flags
								&& !vars.charge(flags.iter().map(|f| f.len() as u64 + 8).sum())
							{
								return true;
							}
							// A folder is filed into once however often the script
							// names it (RFC 5228 section 4.1 allows that), and into
							// at most MAX_FILEINTO different ones. Every other
							// `fileinto` is one copy more of each message stored.
							let known = outcome.fileinto.contains(&folder);
							if !known && outcome.fileinto.len() < MAX_FILEINTO {
								if let Some(flags) = flags {
									outcome.fileinto_flags.insert(folder.clone(), flags);
								}
								outcome.fileinto.push(folder.clone());
							} else if !known {
								outcome.fileinto_over_limit += 1;
							}
							// `:create` (RFC 5490): the delivery side creates the
							// folder if it does not exist before filing. Without
							// it, a missing folder is a run-time error that
							// keeps the message in INBOX (RFC 5228 §2.10.6).
							if has_tag(args, "create") && outcome.fileinto.contains(&folder) {
								outcome.fileinto_creates.insert(folder);
							}
							// `:copy` (RFC 3894) leaves the implicit keep in place. A run
							// that may be wrong about the message keeps it in INBOX too.
							if !has_tag(args, "copy") && !vars.pattern_over_caps() {
								cancel.local = true;
							}
						}
					}
					"redirect" => {
						if let Some(target) = first_str(args) {
							// One run forwards to at most MAX_REDIRECTS addresses, and to
							// an address once (RFC 5228 section 4.2 allows both limits).
							// The action counts as done, so the implicit keep is
							// cancelled, as in 0.19.0. A run with an unknown test keeps
							// the local copy as well: the forward goes out, and the
							// message is not lost if the test was wrong.
							if vars.pattern_over_caps() {
								// As `discard`: no copy leaves for a message the run
								// may be wrong about, and it is kept.
								outcome.keep = true;
							} else if !outcome
								.redirects
								.iter()
								.any(|t| t.eq_ignore_ascii_case(&target))
							{
								if outcome.redirects.len() < MAX_REDIRECTS {
									outcome.redirects.push(target);
								} else {
									outcome.redirects_over_limit += 1;
								}
							}
							if !has_tag(args, "copy") && !vars.has_unsupported() {
								cancel.external = true;
							}
						}
					}
					"stop" => return true,
					// imap4flags (RFC 5232): set/add/remove IMAP flags for delivery.
					"setflag" | "addflag" | "removeflag" => {
						let tokens = flag_list(args);
						// The octets of the list are read, and paid for.
						if !vars.charge(tokens.iter().map(|t| t.len() as u64 + 8).sum()) {
							return true;
						}
						match name.as_str() {
							"setflag" => {
								outcome.flags.clear();
								add_flags(&mut outcome.flags, tokens);
							}
							"addflag" => add_flags(&mut outcome.flags, tokens),
							_ => outcome.flags.retain(|flag| {
								!tokens.iter().any(|t| t.eq_ignore_ascii_case(flag))
							}),
						}
					}
					// `require` and any unsupported action: no-op.
					_ => {}
				}
			}
			Command::If(conditional) => {
				let mut taken = false;
				for branch in &conditional.branches {
					if super::eval::eval_test(&branch.test, message, &outcome.flags, vars) {
						if run(&branch.body, message, outcome, cancel, vars) {
							return true;
						}
						taken = true;
						break;
					}
				}
				if !taken
					&& let Some(body) = &conditional.otherwise
					&& run(body, message, outcome, cancel, vars)
				{
					return true;
				}
			}
		}
	}
	false
}

/// `:subject`, `:from`, `:mime` (others ignored) and the positional reason
/// string. The `:mime` reason is parsed as written, before any expansion: a
/// reason that is an entity only after expansion stays plain text. Each text
/// is expanded once, and only in a script that uses variables.
fn parse_vacation(args: &[Argument], vars: &mut Env) -> Option<VacationRequest> {
	let mut request = VacationRequest {
		days: 7,
		..VacationRequest::default()
	};
	let mut reason = None;
	let mut mime = false;
	let mut iter = args.iter();
	while let Some(arg) = iter.next() {
		match arg {
			Argument::Tag(tag) => match tag.as_str() {
				"days" => {
					if let Some(Argument::Number(days)) = iter.next() {
						request.days = *days;
					}
				}
				"subject" => {
					if let Some(Argument::Str(value)) = iter.next() {
						request.subject = Some(value.clone());
					}
				}
				"from" => {
					if let Some(Argument::Str(value)) = iter.next() {
						request.from = Some(value.clone());
					}
				}
				// `:handle` / `:addresses` carry a value that is not the reason.
				"handle" | "addresses" => {
					iter.next();
				}
				"mime" => mime = true,
				_ => {}
			},
			Argument::Str(value) => reason = Some(value.clone()),
			_ => {}
		}
	}
	let reason = reason?;
	let expanding = vars.uses_variables();
	request.subject = request.subject.map(|text| expand_if(text, expanding, vars));
	request.from = request.from.map(|text| expand_if(text, expanding, vars));
	let parsed = mime
		.then(|| super::vacation::entity::parse(&reason))
		.flatten();
	let (reason, entity) = match parsed {
		Some(entity) if expanding => match super::vacation::entity::expand(&entity, vars) {
			Expanded::Entity(entity) => (entity.body.clone(), Some(entity)),
			Expanded::Plain(text) => (text, None),
		},
		Some(entity) => (entity.body.clone(), Some(entity)),
		None => (expand_if(reason, expanding, vars), None),
	};
	Some(VacationRequest {
		reason,
		entity,
		..request
	})
}

/// `text` expanded when the script uses variables, else as written.
fn expand_if(text: String, expanding: bool, vars: &mut Env) -> String {
	if expanding { vars.expand(&text) } else { text }
}

/// The most different IMAP flags a run puts on a message.
pub const MAX_FLAGS: usize = 32;
/// The longest a flag may be, in octets (the IMAP keyword limit).
pub(crate) const MAX_FLAG_BYTES: usize = 64;

/// Add `tokens` to `flags`: a flag once however it is cased, none over
/// [`MAX_FLAG_BYTES`], and at most [`MAX_FLAGS`] in all (the first ones win).
fn add_flags(flags: &mut Vec<String>, tokens: Vec<String>) {
	for token in tokens {
		if flags.len() >= MAX_FLAGS {
			break;
		}
		if token.len() <= MAX_FLAG_BYTES && !flags.iter().any(|f| f.eq_ignore_ascii_case(&token)) {
			flags.push(token);
		}
	}
}

/// The flags a `:flags` argument of `keep` or `fileinto` gives (RFC 5232
/// section 5), within the limits of [`add_flags`]. `None` when the action has
/// no `:flags`.
fn tagged_flags(args: &[Argument]) -> Option<Vec<String>> {
	let at = args
		.iter()
		.position(|arg| matches!(arg, Argument::Tag(tag) if tag == "flags"))?;
	let tokens: Vec<String> = match args.get(at + 1) {
		Some(Argument::Str(list)) => list.split_whitespace().map(str::to_string).collect(),
		Some(Argument::StrList(list)) => list
			.iter()
			.flat_map(|s| s.split_whitespace().map(str::to_string))
			.collect(),
		_ => Vec::new(),
	};
	let mut flags = Vec::new();
	add_flags(&mut flags, tokens);
	Some(flags)
}

/// Flag tokens from a flag-list argument (each string may hold several flags).
fn flag_list(args: &[Argument]) -> Vec<String> {
	strings(args)
		.iter()
		.flat_map(|s| s.split_whitespace().map(str::to_string))
		.collect()
}

/// The arguments of an action with their variables expanded. The reason of
/// `reject`, the folder of `fileinto` and the address of `redirect` (their first
/// string) are expanded in every script, as 0.19.0 did. Every other string
/// argument is expanded only in a script that uses variables, and is otherwise
/// sent as it was written.
fn expand_action_args(name: &str, args: &[Argument], vars: &mut Env) -> Vec<Argument> {
	let primary = match name {
		"reject" | "ereject" | "fileinto" | "redirect" => primary_string(args),
		_ => None,
	};
	let uses_variables = vars.uses_variables();
	args.iter()
		.enumerate()
		.map(|(at, arg)| {
			let expand = Some(at) == primary || uses_variables;
			match arg {
				Argument::Str(text) if expand => Argument::Str(vars.expand(text)),
				Argument::StrList(list) if expand => {
					Argument::StrList(list.iter().map(|text| vars.expand(text)).collect())
				}
				other => other.clone(),
			}
		})
		.collect()
}

/// The position of the argument [`first_str`] reads.
fn primary_string(args: &[Argument]) -> Option<usize> {
	let mut skip = false;
	for (at, arg) in args.iter().enumerate() {
		match arg {
			Argument::Tag(tag) => skip = takes_argument(tag),
			Argument::Str(_) => {
				if !std::mem::take(&mut skip) {
					return Some(at);
				}
			}
			_ => skip = false,
		}
	}
	None
}

/// The first string argument that is not the argument of a tag (`:flags`,
/// `:comparator`, …), which is what the action acts on.
fn first_str(args: &[Argument]) -> Option<String> {
	let mut skip = false;
	for arg in args {
		match arg {
			Argument::Tag(tag) => skip = takes_argument(tag),
			Argument::Str(s) => {
				if !std::mem::take(&mut skip) {
					return Some(s.clone());
				}
			}
			_ => skip = false,
		}
	}
	None
}

/// All bare strings from arguments, flattening string lists, in order.
pub(super) fn strings(args: &[Argument]) -> Vec<String> {
	let mut out = Vec::new();
	for arg in args {
		match arg {
			Argument::Str(s) => out.push(s.clone()),
			Argument::StrList(list) => out.extend(list.iter().cloned()),
			_ => {}
		}
	}
	out
}

pub(super) fn has_tag(args: &[Argument], tag: &str) -> bool {
	args.iter()
		.any(|arg| matches!(arg, Argument::Tag(t) if t == tag))
}
