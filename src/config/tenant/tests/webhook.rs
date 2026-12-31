//! `[tenant.webhook]`: what the loader accepts and refuses.

use crate::config::{Config, ConfigError};
use crate::test_support::fixtures::fresh_secret;

const HEAD: &str = "hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
	domains = [\"a.example\", \"b.example\"]\n";

fn load(body: &str) -> Result<Config, ConfigError> {
	let config: Config = toml::from_str(&format!("{HEAD}{body}"))
		.map_err(|error| ConfigError::Invalid(error.to_string()))?;
	config.validate()?;
	Ok(config)
}

fn refusal(body: &str) -> String {
	load(body).expect_err("the loader refuses this").to_string()
}

fn tenant(name: &str, domain: &str, webhook: &str) -> String {
	format!("[[tenant]]\nname = \"{name}\"\ndomains = [\"{domain}\"]\n{webhook}")
}

fn hook(url: &str, secret: &str) -> String {
	format!("[tenant.webhook]\nurl = \"{url}\"\nsecret = \"{secret}\"\n")
}

#[test]
fn a_tenant_may_carry_its_own_webhook() {
	let config = load(&format!(
		"{}{}",
		tenant(
			"alpha",
			"a.example",
			&hook("https://alpha.example/hook", &fresh_secret())
		),
		tenant("beta", "b.example", ""),
	))
	.expect("loads");
	let alpha = &config.tenants[0]
		.webhook
		.as_ref()
		.expect("alpha's webhook")
		.0[0];
	assert_eq!(alpha.url, "https://alpha.example/hook");
	assert!(alpha.enabled);
	assert!(config.tenants[1].webhook.is_none());
	assert!(
		config.webhook.is_none(),
		"the server-wide webhook is untouched"
	);
}

#[test]
fn an_install_without_tenant_webhooks_loads_as_it_did() {
	let config = load(&format!(
		"[webhook]\nurl = \"https://ops.example/hook\"\n{}",
		tenant("alpha", "a.example", "")
	))
	.expect("loads");
	assert!(config.active_webhook().is_some());
	assert!(config.tenants[0].webhook.is_none());
}

#[test]
fn the_secret_of_a_tenant_webhook_is_never_printed() {
	let secret = fresh_secret();
	let config = load(&tenant(
		"alpha",
		"a.example",
		&hook("https://alpha.example/hook", &secret),
	))
	.expect("loads");
	assert!(!format!("{config:?}").contains(&secret));
}

#[test]
fn a_tenant_url_passes_the_checks_the_servers_does() {
	for url in [
		"http://alpha.example/hook",
		"ftp://alpha.example/hook",
		"not a url",
	] {
		let message = refusal(&tenant("alpha", "a.example", &hook(url, &fresh_secret())));
		assert!(message.contains("[tenant.webhook]"), "{url}: {message}");
		assert!(message.contains("alpha"), "{url}: {message}");
		assert!(message.contains("must be https"), "{url}: {message}");
	}
	// A loopback endpoint may be plain http, as for the server-wide one.
	load(&tenant(
		"alpha",
		"a.example",
		&hook("http://127.0.0.1:9000/hook", &fresh_secret()),
	))
	.expect("loopback http");
}

#[test]
fn two_webhooks_may_not_sign_with_one_secret() {
	let shared = fresh_secret();
	let message = refusal(&format!(
		"{}{}",
		tenant(
			"alpha",
			"a.example",
			&hook("https://alpha.example/hook", &shared)
		),
		tenant(
			"beta",
			"b.example",
			&hook("https://beta.example/hook", &shared)
		),
	));
	assert!(message.contains("tenant \"beta\""), "{message}");
	assert!(message.contains("tenant \"alpha\""), "{message}");
	assert!(message.contains("secret of its own"), "{message}");
}

#[test]
fn a_tenant_may_not_sign_with_the_servers_secret() {
	let shared = fresh_secret();
	let message = refusal(&format!(
		"[webhook]\nurl = \"https://ops.example/hook\"\nsecret = \"{shared}\"\n{}",
		tenant(
			"alpha",
			"a.example",
			&hook("https://alpha.example/hook", &shared)
		),
	));
	assert!(message.contains("server-wide [webhook]"), "{message}");
}

#[test]
fn a_tenant_webhook_with_no_domains_receives_nothing_and_is_refused() {
	let message = refusal(&format!(
		"[[tenant]]\nname = \"alpha\"\n{}",
		hook("https://alpha.example/hook", &fresh_secret())
	));
	assert!(message.contains("lists no domains"), "{message}");
}

#[test]
fn unknown_keys_in_a_tenant_webhook_are_refused() {
	let message = refusal(&tenant(
		"alpha",
		"a.example",
		"[tenant.webhook]\nurl = \"https://alpha.example/hook\"\ntoken = \"x\"\n",
	));
	assert!(message.contains("token"), "{message}");
}

#[test]
fn an_alert_still_needs_the_servers_own_webhook() {
	let message = refusal(&format!(
		"[[alerts]]\nname = \"storm\"\nmetric = \"bounced\"\nop = \">\"\nthreshold = 1\n\
		 window_secs = 60\ncooldown_secs = 60\nwebhook = true\n{}",
		tenant(
			"alpha",
			"a.example",
			&hook("https://alpha.example/hook", &fresh_secret())
		),
	));
	assert!(message.contains("no [webhook] section"), "{message}");
}

fn several(count: usize) -> String {
	(0..count)
		.map(|n| {
			format!(
				"[[tenant.webhook]]\nurl = \"https://alpha.example/{n}\"\nsecret = \"{}\"\n",
				fresh_secret()
			)
		})
		.collect()
}

#[test]
fn a_tenant_declares_up_to_five_webhooks_unless_a_scope_says_otherwise() {
	let config = load(&tenant("alpha", "a.example", &several(5))).expect("at the cap");
	assert_eq!(
		config.tenants[0]
			.webhook
			.as_ref()
			.map(|hooks| hooks.0.len()),
		Some(5)
	);
	assert!(refusal(&tenant("alpha", "a.example", &several(6))).contains("max_webhooks"));
	let tightened = format!(
		"{}[[limit_scope]]\ntenant = \"alpha\"\nmax_webhooks = 1\n",
		tenant("alpha", "a.example", &several(2))
	);
	assert!(refusal(&tightened).contains("max_webhooks allows 1"));
	let raised = format!(
		"[limits]\nmax_webhooks = 6\n{}",
		tenant("alpha", "a.example", &several(6))
	);
	load(&raised).expect("the server raises it");
	let by_domain = "[[limit_scope]]\ndomain = \"a.example\"\nmax_webhooks = 1\n";
	assert!(refusal(by_domain).contains("declared by a tenant"));
}

/// `[[tenant.webhook]]` entries signing with `secrets`, in order.
fn signing_with(host: &str, secrets: &[&str]) -> String {
	let entry = |(n, secret)| {
		format!("[[tenant.webhook]]\nurl = \"https://{host}.example/{n}\"\nsecret = \"{secret}\"\n")
	};
	secrets.iter().enumerate().map(entry).collect()
}

#[test]
fn one_tenant_may_sign_two_webhooks_with_one_secret() {
	let shared = fresh_secret();
	let hooks = signing_with("alpha", &[&shared, &shared]);
	load(&tenant("alpha", "a.example", &hooks)).expect("loads");
}

#[test]
fn a_secret_two_webhooks_of_one_tenant_share_is_still_refused_to_another() {
	let shared = fresh_secret();
	let message = refusal(&format!(
		"{}{}",
		tenant(
			"alpha",
			"a.example",
			&signing_with("alpha", &[&shared, &shared])
		),
		tenant("beta", "b.example", &signing_with("beta", &[&shared])),
	));
	assert!(message.contains("tenant \"alpha\""), "{message}");
	assert!(message.contains("tenant \"beta\""), "{message}");
}

#[test]
fn a_tenants_second_webhook_may_not_sign_with_the_servers_secret() {
	let shared = fresh_secret();
	let hooks = signing_with("alpha", &[&fresh_secret(), &shared]);
	let message = refusal(&format!(
		"[webhook]\nurl = \"https://ops.example/hook\"\nsecret = \"{shared}\"\n{}",
		tenant("alpha", "a.example", &hooks),
	));
	assert!(message.contains("server-wide [webhook]"), "{message}");
}

#[test]
fn the_cap_counts_each_tenant_separately() {
	let config = load(&format!(
		"{}{}",
		tenant("alpha", "a.example", &several(3)),
		tenant("beta", "b.example", &several(3)),
	))
	.expect("three each, under a cap of five");
	assert_eq!(config.tenants.len(), 2);
}

#[test]
fn a_tenant_without_a_name_is_capped_by_the_server() {
	let message = refusal(&format!(
		"[[tenant]]\ndomains = [\"a.example\"]\n{}",
		several(6)
	));
	assert!(message.contains("max_webhooks"), "{message}");
}

#[test]
fn a_tenant_entry_may_not_raise_the_servers_webhook_cap() {
	for (scoped, count) in [("3", 2), ("\"unlimited\"", 6)] {
		let message = refusal(&format!(
			"[limits]\nmax_webhooks = 1\n{}[[limit_scope]]\ntenant = \"alpha\"\nmax_webhooks = {scoped}\n",
			tenant("alpha", "a.example", &several(count))
		));
		assert!(
			message.contains("a scope only tightens"),
			"{scoped}: {message}"
		);
	}
}

#[test]
fn every_entry_of_the_array_is_validated_as_the_first_one() {
	let hooks = format!(
		"[[tenant.webhook]]\nurl = \"https://alpha.example/hook\"\nsecret = \"{}\"\n\
		 [[tenant.webhook]]\nurl = \"http://alpha.example/hook\"\nsecret = \"{}\"\n",
		fresh_secret(),
		fresh_secret()
	);
	let message = refusal(&tenant("alpha", "a.example", &hooks));
	assert!(message.contains("[tenant.webhook]"), "{message}");
	assert!(message.contains("alpha"), "{message}");
	assert!(message.contains("must be https"), "{message}");
}

#[test]
fn unlimited_max_webhooks_lets_a_tenant_declare_six() {
	let config = load(&format!(
		"[limits]\nmax_webhooks = \"unlimited\"\n{}",
		tenant("alpha", "a.example", &several(6))
	))
	.expect("unlimited loads six webhooks");
	assert_eq!(
		config.tenants[0]
			.webhook
			.as_ref()
			.map(|hooks| hooks.0.len()),
		Some(6)
	);
}

#[test]
fn max_webhooks_zero_refuses_the_one_webhook_of_a_tenant() {
	let message = refusal(&format!(
		"[limits]\nmax_webhooks = 0\n{}",
		tenant("alpha", "a.example", &several(1))
	));
	assert!(message.contains("max_webhooks allows 0"), "{message}");
}

#[test]
fn an_unlimited_server_cap_still_lets_a_tenant_scope_hold_it_to_two() {
	let unlimited = "[limits]\nmax_webhooks = \"unlimited\"\n";
	let scope = "[[limit_scope]]\ntenant = \"alpha\"\nmax_webhooks = 2\n";
	let message = refusal(&format!(
		"{unlimited}{}{scope}",
		tenant("alpha", "a.example", &several(3))
	));
	assert!(message.contains("max_webhooks allows 2"), "{message}");
	load(&format!(
		"{unlimited}{}{scope}",
		tenant("alpha", "a.example", &several(2))
	))
	.expect("two webhooks are within the scope");
}

#[test]
fn an_account_scope_may_not_set_max_webhooks() {
	let message = refusal("[[limit_scope]]\naccount = \"alice\"\nmax_webhooks = 1\n");
	assert!(message.contains("sets max_webhooks"), "{message}");
	assert!(message.contains("declared by a tenant"), "{message}");
}

#[test]
fn an_unnamed_tenant_with_six_webhooks_is_capped_at_five_and_labelled() {
	let message = refusal(&format!(
		"[[tenant]]\ndomains = [\"a.example\"]\n{}",
		several(6)
	));
	assert!(
		message
			.contains("tenant \"<unnamed tenant>\" declares 6 webhooks and max_webhooks allows 5"),
		"{message}"
	);
}
