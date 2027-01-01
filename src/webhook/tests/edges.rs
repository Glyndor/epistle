//! Edge cases of a tenant's several webhooks: each signs with its own secret,
//! an alias reaches all of them, and switched-off ones post nowhere.

use super::support::{bodies, quiet, settle, signed_receiver};
use super::tenants::{alpha_twice, received_for, signature_of};
use super::*;
use crate::test_support::fixtures::fresh_secret;

#[tokio::test]
async fn each_webhook_of_a_tenant_signs_with_its_own_secret() {
	let (first_url, first) = signed_receiver().await;
	let (second_url, second) = signed_receiver().await;
	let (one, two) = (fresh_secret(), fresh_secret());
	let config = alpha_twice(None, (&first_url, &one), (&second_url, &two));
	let webhook = from_config(&config).expect("a poster");
	webhook
		.notify_received(&received_for("alice@a.example"), [0; 32])
		.await;
	settle(|| !bodies(&first).is_empty() && !bodies(&second).is_empty()).await;
	quiet().await;
	let (body, signature) = signature_of(&first, 0);
	assert_eq!(signature, Some(sign(&one, body.as_bytes())));
	let (body, signature) = signature_of(&second, 0);
	assert_eq!(signature, Some(sign(&two, body.as_bytes())));
}

#[tokio::test]
async fn an_alias_of_the_tenant_domain_reaches_both_of_its_webhooks_and_not_the_default() {
	let (default_url, default) = signed_receiver().await;
	let (first_url, first) = signed_receiver().await;
	let (second_url, second) = signed_receiver().await;
	let config = alpha_twice(
		Some((&default_url, &fresh_secret())),
		(&first_url, &fresh_secret()),
		(&second_url, &fresh_secret()),
	);
	let webhook = from_config(&config).expect("a poster");
	webhook
		.notify_received(&received_for("alice@alias-a.example"), [0; 32])
		.await;
	settle(|| !bodies(&first).is_empty() && !bodies(&second).is_empty()).await;
	quiet().await;
	assert_eq!(bodies(&first).len(), 1, "the first webhook");
	assert_eq!(bodies(&second).len(), 1, "the second webhook");
	assert!(
		bodies(&default).is_empty(),
		"the server-wide webhook got the alias's event"
	);
}

#[tokio::test]
async fn a_tenant_whose_two_webhooks_are_off_posts_nowhere_even_with_a_server_wide_webhook() {
	let (default_url, default) = signed_receiver().await;
	let (first_url, first) = signed_receiver().await;
	let (second_url, second) = signed_receiver().await;
	let mut config = alpha_twice(
		Some((&default_url, &fresh_secret())),
		(&first_url, &fresh_secret()),
		(&second_url, &fresh_secret()),
	);
	for hook in &mut config.tenants[0].webhook.as_mut().expect("alpha").0 {
		hook.enabled = false;
	}
	let webhook = from_config(&config).expect("a poster");
	webhook
		.notify_received(&received_for("alice@a.example"), [0; 32])
		.await;
	// A domain of no tenant still reaches the server-wide webhook, so the
	// poster is alive and the silence above is alpha's alone.
	webhook
		.notify_received(&received_for("carol@c.example"), [0; 32])
		.await;
	settle(|| !bodies(&default).is_empty()).await;
	quiet().await;
	assert_eq!(bodies(&default).len(), 1);
	assert!(
		bodies(&default)[0].contains("carol@c.example"),
		"the default got something other than carol's event"
	);
	assert!(bodies(&first).is_empty(), "the first off webhook posted");
	assert!(bodies(&second).is_empty(), "the second off webhook posted");
}
