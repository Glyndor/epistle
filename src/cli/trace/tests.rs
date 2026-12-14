use super::*;

/// A configuration that still has `[otel]` is told the section does nothing.
#[test]
fn a_configured_section_is_reported_as_ignored() {
	let otel: Otel = toml::from_str(r#"endpoint = "http://localhost:4318""#).expect("parse");
	assert_eq!(
		otel_notice(Some(&otel)),
		Some("the [otel] section is ignored: this version does not export traces")
	);
}

/// Without the section there is nothing to say.
#[test]
fn an_absent_section_draws_no_warning() {
	assert_eq!(otel_notice(None), None);
}
