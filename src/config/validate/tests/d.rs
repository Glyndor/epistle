//! Validation tests for the `[[tenant]]` block. Split out of `src/config/validate/tests/base.rs`
//! to stay under the line limit, matching the precedent set by the alert tests
//! in `src/config/validate/tests/c.rs`.

use super::base::config_from;
use crate::config::{Config, ConfigError};

#[test]
fn a_tenant_with_no_caps_loads() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example"]

[[tenant]]
domains = ["acme.example"]
"#,
	);
	assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn a_tenant_must_reference_configured_domains() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example"]

[[tenant]]
name = "a"
domains = ["unknown.example"]
"#,
	);
	let message = result.expect_err("unknown domain").to_string();
	assert!(message.contains("unknown.example"), "{message}");
	assert!(message.contains("not a configured domain"), "{message}");
}

#[test]
fn duplicate_tenant_names_are_rejected() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example", "acme-mail.example"]

[[tenant]]
name = "a"
domains = ["acme.example"]

[[tenant]]
name = "a"
domains = ["acme-mail.example"]
"#,
	);
	let message = result.expect_err("duplicate tenant name").to_string();
	assert!(message.contains("more than once"), "{message}");
}

fn tenants_named(first: &str, second: &str) -> Result<Config, ConfigError> {
	config_from(&format!(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example", "acme-mail.example"]

[[tenant]]
name = "{first}"
domains = ["acme.example"]

[[tenant]]
name = "{second}"
domains = ["acme-mail.example"]
"#
	))
}

#[test]
fn tenant_names_that_differ_only_in_case_are_rejected_naming_both() {
	let message = tenants_named("Acme", "acme")
		.expect_err("names differing in case")
		.to_string();
	assert!(message.contains("\"Acme\""), "{message}");
	assert!(message.contains("\"acme\""), "{message}");
	assert!(message.contains("differ only in case"), "{message}");
}

#[test]
fn tenant_names_that_differ_only_in_spacing_are_rejected_naming_both() {
	let message = tenants_named(" acme", "acme")
		.expect_err("names differing in spacing")
		.to_string();
	assert!(message.contains("\" acme\""), "{message}");
	assert!(message.contains("\"acme\""), "{message}");
	assert!(message.contains("differ only in case"), "{message}");
}

#[test]
fn tenant_names_that_differ_only_in_unicode_case_are_rejected_naming_both() {
	let message = tenants_named("Ärger", "ärger")
		.expect_err("names differing in unicode case")
		.to_string();
	assert!(message.contains("\"Ärger\""), "{message}");
	assert!(message.contains("\"ärger\""), "{message}");
	assert!(message.contains("differ only in case"), "{message}");
}

#[test]
fn tenant_names_that_differ_are_accepted() {
	tenants_named("acme", "other").expect("distinct names load");
}

#[test]
fn two_tenants_claiming_the_same_domain_is_rejected_naming_both() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["shared.example"]

[[tenant]]
name = "a"
domains = ["shared.example"]

[[tenant]]
name = "b"
domains = ["shared.example"]
"#,
	);
	let message = result.expect_err("domain in two tenants").to_string();
	assert!(message.contains("\"a\""), "{message}");
	assert!(message.contains("\"b\""), "{message}");
	assert!(message.contains("shared.example"), "{message}");
}

#[test]
fn max_domains_smaller_than_declared_is_rejected() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["a.example", "b.example"]

[[tenant]]
name = "a"
domains = ["a.example", "b.example"]
max_domains = 1
"#,
	);
	let message = result.expect_err("max_domains too small").to_string();
	assert!(message.contains("max_domains"), "{message}");
}

#[test]
fn tenant_quota_smaller_than_sum_of_domain_quotas_is_rejected() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["a.example", "b.example"]

domain_quotas = { "a.example" = 100, "b.example" = 100 }

[[tenant]]
name = "tiny"
domains = ["a.example", "b.example"]
quota_bytes = 150
"#,
	);
	let message = result.expect_err("quota unreachable").to_string();
	assert!(message.contains("quota_bytes"), "{message}");
	assert!(message.contains("150"), "{message}");
	assert!(message.contains("200"), "{message}");
}

#[test]
fn tenant_quota_equal_to_sum_of_domain_quotas_loads() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["a.example", "b.example"]

domain_quotas = { "a.example" = 100, "b.example" = 100 }

[[tenant]]
name = "exact"
domains = ["a.example", "b.example"]
quota_bytes = 200
"#,
	);
	assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn no_tenants_section_is_the_identity() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["example.org"]
"#,
	);
	assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn a_tenant_key_without_a_tenant_name_is_rejected() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example"]

[[tenant]]
domains = ["acme.example"]
encryption_key_file = "/etc/glyndor/epistle/secrets/acme.key"
"#,
	);
	let message = result.expect_err("unnamed keyed tenant").to_string();
	assert!(message.contains("needs a name"), "{message}");
}

#[test]
fn tenant_keys_without_encryption_at_rest_is_rejected() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example"]

[storage]
tenant_keys = true
"#,
	);
	let message = result.expect_err("tenant keys need encryption").to_string();
	assert!(message.contains("needs encrypt_at_rest"), "{message}");
}

#[test]
fn a_named_tenant_may_reference_its_own_key_file() {
	let result = config_from(
		r#"
hostname = "mail.example.org"
data_dir = "/var/lib/mail"
domains = ["acme.example"]

[[tenant]]
name = "acme"
domains = ["acme.example"]
encryption_key_file = "/etc/glyndor/epistle/secrets/acme.key"
"#,
	);
	assert!(result.is_ok(), "{:?}", result.err());
}
