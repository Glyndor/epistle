//! The modifiers of `set` (RFC 5229 section 4.1). They are applied to the
//! expanded value, highest precedence first, so `:upperfirst :lower` lowers the
//! whole value and then capitalises its first character.

use std::cmp::Reverse;

use super::super::ast::Argument;

/// One modifier of `set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::sieve) enum Modifier {
	Lower,
	Upper,
	LowerFirst,
	UpperFirst,
	QuoteWildcard,
	Length,
}

impl Modifier {
	/// The modifier a tag names (tags are lower case here, the lexer folds them).
	fn from_tag(tag: &str) -> Option<Self> {
		Some(match tag {
			"lower" => Modifier::Lower,
			"upper" => Modifier::Upper,
			"lowerfirst" => Modifier::LowerFirst,
			"upperfirst" => Modifier::UpperFirst,
			"quotewildcard" => Modifier::QuoteWildcard,
			"length" => Modifier::Length,
			_ => return None,
		})
	}

	/// RFC 5229 section 4.1: `:lower` and `:upper` 40, `:lowerfirst` and
	/// `:upperfirst` 30, `:quotewildcard` 20, `:length` 10.
	fn precedence(self) -> u8 {
		match self {
			Modifier::Lower | Modifier::Upper => 40,
			Modifier::LowerFirst | Modifier::UpperFirst => 30,
			Modifier::QuoteWildcard => 20,
			Modifier::Length => 10,
		}
	}

	fn apply(self, value: &str) -> String {
		match self {
			Modifier::Lower => value.to_lowercase(),
			Modifier::Upper => value.to_uppercase(),
			Modifier::LowerFirst => change_first(value, false),
			Modifier::UpperFirst => change_first(value, true),
			Modifier::QuoteWildcard => {
				let mut out = String::with_capacity(value.len());
				for c in value.chars() {
					if matches!(c, '*' | '?' | '\\') {
						out.push('\\');
					}
					out.push(c);
				}
				out
			}
			Modifier::Length => value.chars().count().to_string(),
		}
	}
}

/// `value` with its first character upper or lower case.
fn change_first(value: &str, upper: bool) -> String {
	let mut chars = value.chars();
	match chars.next() {
		None => String::new(),
		Some(first) => {
			let head: String = if upper {
				first.to_uppercase().collect()
			} else {
				first.to_lowercase().collect()
			};
			head + chars.as_str()
		}
	}
}

/// The modifiers `args` of a `set` give, highest precedence first. Tags that are
/// not modifiers are not read here. `None` when two of them have the same
/// precedence, which RFC 5229 section 4.1 makes an error.
pub(in crate::sieve) fn of(args: &[Argument]) -> Option<Vec<Modifier>> {
	let mut found: Vec<Modifier> = args
		.iter()
		.filter_map(|arg| match arg {
			Argument::Tag(tag) => Modifier::from_tag(tag),
			_ => None,
		})
		.collect();
	found.sort_by_key(|modifier| Reverse(modifier.precedence()));
	let clash = found
		.windows(2)
		.any(|pair| pair[0].precedence() == pair[1].precedence());
	(!clash).then_some(found)
}

/// `value` with each modifier applied in turn.
pub(in crate::sieve) fn apply_all(modifiers: &[Modifier], value: &str) -> String {
	modifiers
		.iter()
		.fold(value.to_string(), |text, modifier| modifier.apply(&text))
}
