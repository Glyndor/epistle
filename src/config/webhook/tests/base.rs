use super::*;

#[derive(Debug, serde::Deserialize)]
struct Tenant {
	webhook: TenantWebhooks,
}

#[test]
fn parses_webhook_section() {
	let webhook: Webhook = toml::from_str(
		r#"
url = "https://hooks.example/mail"
secret = "s3cret"
"#,
	)
	.expect("parse webhook");
	assert_eq!(webhook.url, "https://hooks.example/mail");
	assert_eq!(webhook.secret.as_deref(), Some("s3cret"));
}

#[test]
fn a_webhook_is_on_unless_it_says_otherwise() {
	let on: Webhook = toml::from_str(r#"url = "https://hooks.example/mail""#).expect("parse");
	assert!(on.enabled);
	let off: Webhook = toml::from_str(
		r#"
url = "https://hooks.example/mail"
enabled = false
"#,
	)
	.expect("parse");
	assert!(!off.enabled);
}

#[test]
fn an_empty_webhook_array_is_refused() {
	assert!(toml::from_str::<Tenant>("webhook = []").is_err());
	let one: Tenant =
		toml::from_str("[[webhook]]\nurl = \"https://hooks.example/mail\"").expect("parse");
	assert_eq!(one.webhook.0.len(), 1);
}

#[test]
fn secret_is_optional_and_unknown_keys_rejected() {
	let webhook: Webhook = toml::from_str(r#"url = "https://hooks.example/mail""#).expect("parse");
	assert!(webhook.secret.is_none());
	assert!(toml::from_str::<Webhook>(r#"url = "x""#).is_ok());
	assert!(toml::from_str::<Webhook>(r#"nope = "x""#).is_err());
}

#[test]
fn the_array_form_reads_enabled_for_each_entry() {
	let parsed: Tenant = toml::from_str(
		"[[webhook]]\nurl = \"https://hooks.example/mail\"\nenabled = false\n\n\
		 [[webhook]]\nurl = \"https://hooks.example/two\"\n",
	)
	.expect("parse");
	let hooks = &parsed.webhook.0;
	assert_eq!(hooks.len(), 2);
	assert!(!hooks[0].enabled);
	assert!(hooks[1].enabled);
}

#[test]
fn an_unknown_key_in_one_array_entry_is_refused_and_named() {
	let message = toml::from_str::<Tenant>(
		"[[webhook]]\nurl = \"https://hooks.example/mail\"\n\n\
		 [[webhook]]\nurl = \"https://hooks.example/two\"\ntoken = \"x\"\n",
	)
	.expect_err("refused")
	.to_string();
	assert!(message.contains("token"), "{message}");
}

#[test]
fn the_debug_of_a_webhook_never_shows_the_userinfo_of_its_url() {
	let webhook: Webhook =
		toml::from_str(r#"url = "https://u:SENTINEL@hooks.example/mail""#).expect("parse");
	let shown = format!("{webhook:?}");
	assert!(!shown.contains("SENTINEL"), "{shown}");
	assert!(shown.contains("https://***@hooks.example/mail"), "{shown}");
}
