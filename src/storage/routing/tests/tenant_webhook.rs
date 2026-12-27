//! A message received for a tenant's domain is announced to that tenant's
//! webhook and to no other. A recipient whose Sieve rule refused the message
//! is announced to no webhook, and the other recipients are announced as usual.

use super::*;
use crate::test_support::fixtures::fresh_secret;
use crate::webhook::tests::support::{bodies, quiet, settle, signed_receiver, tenant_config};

fn two_domains() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		[
			"a.example".to_string(),
			"b.example".to_string(),
			"c.example".to_string(),
		],
		[
			("alice@a.example".to_string(), "alice".to_string()),
			("bob@b.example".to_string(), "bob".to_string()),
			("carol@c.example".to_string(), "carol".to_string()),
		],
	))
}

fn mail_for(recipient: &str) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "origin@elsewhere.example".into(),
		recipients: vec![recipient.into()],
		data: b"Subject: ping\r\n\r\nhi\r\n".to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

#[tokio::test]
async fn a_received_message_is_announced_to_the_webhook_of_its_recipients_tenant() {
	let (default_url, default) = signed_receiver().await;
	let (alpha_url, alpha) = signed_receiver().await;
	let (beta_url, beta) = signed_receiver().await;
	let config = tenant_config(
		Some((&default_url, &fresh_secret())),
		Some((&alpha_url, &fresh_secret())),
		Some((&beta_url, &fresh_secret())),
	);
	let dir = tempfile::tempdir().expect("tempdir");
	let sink = SplitDelivery::new(dir.path(), two_domains())
		.expect("sink")
		.with_webhook(Arc::new(
			crate::webhook::from_config(&config).expect("a poster"),
		));
	for recipient in ["alice@a.example", "bob@b.example", "carol@c.example"] {
		sink.deliver(mail_for(recipient)).expect("deliver");
	}
	settle(|| {
		!bodies(&alpha).is_empty() && !bodies(&beta).is_empty() && !bodies(&default).is_empty()
	})
	.await;
	quiet().await;
	let (alpha, beta, default) = (bodies(&alpha), bodies(&beta), bodies(&default));
	assert_eq!((alpha.len(), beta.len(), default.len()), (1, 1, 1));
	assert!(alpha[0].contains("alice@a.example"), "{}", alpha[0]);
	assert!(beta[0].contains("bob@b.example"), "{}", beta[0]);
	assert!(default[0].contains("carol@c.example"), "{}", default[0]);
}

#[tokio::test]
async fn a_recipient_refused_by_its_rule_is_not_announced_and_the_other_is() {
	let (default_url, default) = signed_receiver().await;
	let config = tenant_config(Some((&default_url, &fresh_secret())), None, None);
	let directory = DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
		],
	));
	let dir = tempfile::tempdir().expect("tempdir");
	let account_dir = dir.path().join("accounts").join("alice");
	std::fs::create_dir_all(&account_dir).expect("mkdir");
	std::fs::write(account_dir.join("filter.sieve"), "reject \"no thanks\";").expect("filter");
	let sink = SplitDelivery::new(dir.path(), directory)
		.expect("sink")
		.with_webhook(Arc::new(
			crate::webhook::from_config(&config).expect("a poster"),
		));
	let mut msg = mail_for("alice@example.org");
	msg.recipients.push("bob@example.org".into());
	msg.sender_verified = true;
	sink.deliver(msg).expect("deliver");
	settle(|| !bodies(&default).is_empty()).await;
	quiet().await;
	let default = bodies(&default);
	assert_eq!(default.len(), 1, "{default:?}");
	assert!(default[0].contains("bob@example.org"), "{}", default[0]);
}

#[tokio::test]
async fn a_postmaster_route_refused_by_its_rule_is_not_announced_under_the_address_sent_to() {
	let (default_url, default) = signed_receiver().await;
	let config = tenant_config(Some((&default_url, &fresh_secret())), None, None);
	// aaa.example has no postmaster of its own: its mail goes to example.org's.
	let directory = DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["aaa.example".to_string(), "example.org".to_string()],
		[
			(
				"postmaster@example.org".to_string(),
				"postmaster".to_string(),
			),
			("bob@example.org".to_string(), "bob".to_string()),
		],
	));
	let dir = tempfile::tempdir().expect("tempdir");
	let account_dir = dir.path().join("accounts").join("postmaster");
	std::fs::create_dir_all(&account_dir).expect("mkdir");
	std::fs::write(account_dir.join("filter.sieve"), "reject \"no thanks\";").expect("filter");
	let sink = SplitDelivery::new(dir.path(), directory)
		.expect("sink")
		.with_webhook(Arc::new(
			crate::webhook::from_config(&config).expect("a poster"),
		));
	let mut msg = mail_for("postmaster@aaa.example");
	msg.recipients.push("bob@example.org".into());
	msg.sender_verified = true;
	sink.deliver(msg).expect("deliver");
	settle(|| !bodies(&default).is_empty()).await;
	quiet().await;
	let default = bodies(&default);
	assert_eq!(default.len(), 1, "{default:?}");
	assert!(default[0].contains("bob@example.org"), "{}", default[0]);
}

#[tokio::test]
async fn a_recipient_whose_mailbox_is_full_is_not_announced_and_the_other_is() {
	let (default_url, default) = signed_receiver().await;
	let config = tenant_config(Some((&default_url, &fresh_secret())), None, None);
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[
				("alice@example.org".to_string(), "alice".to_string()),
				("bob@example.org".to_string(), "bob".to_string()),
			],
		)
		.with_account_quotas([("alice".to_string(), 1u64)]),
	);
	let dir = tempfile::tempdir().expect("tempdir");
	let sink = SplitDelivery::new(dir.path(), directory)
		.expect("sink")
		.with_webhook(Arc::new(
			crate::webhook::from_config(&config).expect("a poster"),
		));
	let mut msg = mail_for("alice@example.org");
	msg.recipients.push("bob@example.org".into());
	sink.deliver(msg).expect("deliver");
	settle(|| !bodies(&default).is_empty()).await;
	quiet().await;
	let default = bodies(&default);
	assert_eq!(default.len(), 1, "{default:?}");
	assert!(default[0].contains("bob@example.org"), "{}", default[0]);
}
