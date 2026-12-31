use super::Calendar;

fn parse(text: &str) -> Calendar {
	toml::from_str::<std::collections::HashMap<String, Calendar>>(text)
		.expect("parse")
		.remove("calendar")
		.unwrap_or_default()
}

#[test]
fn floating_times_are_utc_unless_a_zone_is_named() {
	assert_eq!(parse("").default_timezone, "UTC");
	assert_eq!(parse("[calendar]\n").default_timezone, "UTC");
	assert!(Calendar::default().validate().is_ok());
}

#[test]
fn a_name_that_is_no_zone_is_refused() {
	let named = parse("[calendar]\ndefault_timezone = \"../../etc/passwd\"\n");
	assert!(named.validate().is_err());
}

#[cfg(unix)]
#[test]
fn a_database_zone_is_accepted() {
	let named = parse("[calendar]\ndefault_timezone = \"America/Bogota\"\n");
	assert_eq!(named.default_timezone, "America/Bogota");
	assert!(named.validate().is_ok());
}
