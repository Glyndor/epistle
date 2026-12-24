//! The warning for `read` and `write` and the release that ends them.

use crate::api::api_keys::legacy_cutoff::{LEGACY_SCOPES_REFUSED_FROM, refused_at, warning};

#[test]
fn legacy_warning_names_the_cutoff() {
	let text = warning("ci");
	assert!(text.contains(LEGACY_SCOPES_REFUSED_FROM), "{text}");
	assert!(text.contains("epistle api-key set ci --scope"), "{text}");
	assert!(text.contains("management and mail"), "{text}");
	assert!(!text.contains("0.19.0"), "{text}");
}

/// The cut-off split into its numbers, so the cases below move with the constant.
fn cutoff_parts() -> (u64, u64, u64) {
	let numbers: Vec<u64> = LEGACY_SCOPES_REFUSED_FROM
		.split('.')
		.map(|part| part.parse().expect("the cut-off is major.minor.patch"))
		.collect();
	assert_eq!(numbers.len(), 3, "{LEGACY_SCOPES_REFUSED_FROM}");
	(numbers[0], numbers[1], numbers[2])
}

#[test]
fn cutoff_is_not_reached_before_its_version() {
	let (major, minor, patch) = cutoff_parts();
	assert!(minor >= 1, "{LEGACY_SCOPES_REFUSED_FROM}");
	assert!(!refused_at("0.14.0"));
	assert!(!refused_at("0.15.0"));
	assert!(!refused_at(&format!("{major}.{}.999", minor - 1)));
	assert!(refused_at(LEGACY_SCOPES_REFUSED_FROM));
	assert!(refused_at(&format!("{major}.{minor}.{}", patch + 1)));
	assert!(refused_at(&format!("{}.0.0", major + 1)));
	assert!(!refused_at("0.9.0"), "compared as numbers, not as text");
}

#[test]
fn an_unreadable_version_is_not_past_the_cutoff() {
	assert!(!refused_at(""));
	assert!(!refused_at("nightly"));
	assert!(!refused_at("0.19"));
}
