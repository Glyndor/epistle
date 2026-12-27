use std::collections::HashMap;

use super::*;

fn expand_with(input: &str) -> String {
	let table = HashMap::from([("name".to_string(), "Work".to_string())]);
	expand(
		input,
		|name| table.get(name).map(String::as_str),
		usize::MAX,
	)
}

#[test]
fn expands_known_and_unknown_variables() {
	assert_eq!(expand_with("a/${name}/b"), "a/Work/b");
	// An unset variable expands to empty.
	assert_eq!(expand_with("x${missing}y"), "xy");
	// No reference: returned unchanged via the fast path.
	assert_eq!(expand_with("plain"), "plain");
}

#[test]
fn unterminated_reference_is_kept_literally() {
	assert_eq!(expand_with("a${name"), "a${name");
	assert_eq!(expand_with("${"), "${");
}

#[test]
fn a_dollar_brace_that_is_not_a_variable_name_is_left_as_it_is() {
	// RFC 5229 section 3: `${doh!}` and `${fo\\o}` are not variable names.
	assert_eq!(
		expand("a ${50% off} b", |_| None::<&str>, 100),
		"a ${50% off} b"
	);
	assert_eq!(expand("${doh!}", |_| None::<&str>, 100), "${doh!}");
	assert_eq!(expand("${fo\\o}", |_| None::<&str>, 100), "${fo\\o}");
}

#[test]
fn a_well_formed_name_never_set_is_empty() {
	assert_eq!(expand("[${missing}]", |_| None::<&str>, 100), "[]");
	assert_eq!(expand("[${ns.name}]", |_| None::<&str>, 100), "[]");
	assert_eq!(expand("[${1}]", |_| None::<&str>, 100), "[]");
}
