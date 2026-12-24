//! The start-up warning about `[api] admins` entries that name no account. An
//! entry is judged the way the grant and the protection read it: folded with the
//! directory's rule, and refused by the local rule only when no LDAP or SQL
//! directory could hold it.

use super::super::api_listener::unusable_admins;

fn entries(external: bool, admins: &[&str]) -> Vec<String> {
	unusable_admins(
		external,
		&admins.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
	)
	.into_iter()
	.map(|unusable| unusable.entry)
	.collect()
}

/// `Ops` names the local account `ops`: the grant keeps the folded form, so no
/// warning is due.
#[test]
fn an_entry_in_capitals_that_folds_to_an_account_is_not_warned_about() {
	assert!(unusable_admins(false, &["Ops".to_string()]).is_empty());
	assert!(unusable_admins(false, &[" ops ".to_string()]).is_empty());
}

/// An address is never a local account name, so it is warned about without an
/// external directory. With one, an LDAP entry without an account attribute is
/// named by its mail address, so the address may be a name it holds: no warning.
#[test]
fn an_address_is_warned_about_only_when_no_directory_could_hold_it() {
	let local = unusable_admins(false, &["ops@example.com".to_string()]);
	assert_eq!(local.len(), 1);
	assert_eq!(
		local[0].hint,
		Some("an account name is expected, not an address")
	);
	assert!(entries(true, &["ops@example.com"]).is_empty());
}

/// The shapes no directory name can take are warned about even with an
/// external directory: they are not account names anywhere.
#[test]
fn a_shape_no_directory_can_hold_is_warned_about_with_an_external_directory() {
	assert_eq!(entries(true, &["a/b"]).len(), 1);
	assert_eq!(entries(true, &["a\\b"]).len(), 1);
	assert_eq!(entries(true, &[".."]).len(), 1);
	assert_eq!(entries(true, &[""]).len(), 1);
}

/// An entry that carries a line break or a bidirectional control is logged
/// escaped: the message has no raw control character to forge a second line.
#[test]
fn an_entry_with_control_characters_is_logged_escaped() {
	for raw in ["a\nb", "a\u{202E}b", "a\u{009B}b"] {
		let logged = entries(false, &[raw]);
		assert_eq!(logged.len(), 1, "{raw:?} is refused");
		assert!(
			logged[0]
				.chars()
				.all(|c| !c.is_control() && c != '\u{202E}'),
			"the logged entry has a raw control character: {:?}",
			logged[0]
		);
	}
}
