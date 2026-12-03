//! A multi-target alias that reaches a member in another domain: the scopes of
//! the member's domain and tenant judge the mail as they would if it were
//! written to the member, whichever domain names the alias.

use super::*;

const PASS: &str = "v=spf1 ip4:192.0.2.0/24 -all";

/// The member's domain denies `friend.example.net`.
const DOMAIN_DENY: &str = "[[antispam_scope]]\ndomain = \"example.com\"\n[antispam_scope.senders]\ndeny = [\"friend.example.net\"]\n";

/// The member's tenant denies `friend.example.net`.
const TENANT_DENY: &str = "[[tenant]]\nname = \"acme\"\ndomains = [\"example.com\"]\n\n[[antispam_scope]]\ntenant = \"acme\"\n[antispam_scope.senders]\ndeny = [\"friend.example.net\"]\n";

/// Only the alias's domain favours `partner.example.net`.
const ALIAS_DOMAIN_ALLOW: &str = "[[antispam_scope]]\ndomain = \"example.org\"\n[antispam_scope.senders]\nallow = [\"partner.example.net\"]\n";

/// Both domains favour `partner.example.net`.
const BOTH_ALLOW: &str = "[[antispam_scope]]\ndomain = \"example.org\"\n[antispam_scope.senders]\nallow = [\"partner.example.net\"]\n\n[[antispam_scope]]\ndomain = \"example.com\"\n[antispam_scope.senders]\nallow = [\"partner.example.net\"]\n";

/// A server whose `team@example.org` delivers to carol of `example.com`.
fn with_team(sink: &Arc<MemorySink>, scopes: &str) -> Server {
	let directory = DirectoryHandle::new(
		Directory::new(
			["example.org".to_string(), "example.com".to_string()],
			[
				("bob@example.org".to_string(), "bob".to_string()),
				("carol@example.com".to_string(), "carol".to_string()),
			],
		)
		.with_aliases([(
			"team@example.org".to_string(),
			crate::smtp::directory::AliasSpec {
				members: vec!["carol@example.com".into()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	Server::new("mail.example.org", sink.clone() as Arc<dyn MessageSink>)
		.with_directory(directory)
		.with_scopes(super::scopes(scopes))
}

/// What the server says to `recipient` from `a@friend.example.net`.
async fn rcpt_from_friend(scopes: &str, recipient: &str) -> String {
	let sink = Arc::new(MemorySink::new());
	run(
		with_team(&sink, scopes),
		&sink,
		&format!(
			"EHLO client.example.org\r\nMAIL FROM:<a@friend.example.net>\r\nRCPT TO:<{recipient}>\r\nQUIT\r\n"
		),
	)
	.await
	.output
}

#[tokio::test]
async fn the_scope_of_a_members_domain_or_tenant_applies_to_the_alias() {
	for scopes in [DOMAIN_DENY, TENANT_DENY] {
		let direct = rcpt_from_friend(scopes, "carol@example.com").await;
		assert!(
			direct.contains("550 5.7.1 sender not accepted"),
			"{scopes}: {direct}"
		);
		let through_alias = rcpt_from_friend(scopes, "team@example.org").await;
		assert!(
			through_alias.contains("550 5.7.1 sender not accepted"),
			"{scopes}: {through_alias}"
		);
		let elsewhere = rcpt_from_friend(scopes, "bob@example.org").await;
		assert!(
			!elsewhere.contains("sender not accepted"),
			"the control is accepted: {elsewhere}"
		);
	}
}

/// Deliver a verified message from `partner.example.net` to the alias, with
/// every message scored as spam, so only a favoured sender skips the score.
async fn deliver_to_team(scopes: &str) -> Run {
	let sink = Arc::new(MemorySink::new());
	let server = with_team(&sink, scopes)
		.with_spf(dns(&[("partner.example.net", PASS)]))
		.with_bayes(Arc::new(SpamScorer))
		.with_bayes_thresholds(0.9, None);
	run(
		server,
		&sink,
		&script(
			"a@partner.example.net",
			&["team@example.org"],
			&plain("a@partner.example.net"),
		),
	)
	.await
}

#[tokio::test]
async fn an_allow_of_the_alias_domain_alone_does_not_favour_a_member_elsewhere() {
	let alone = deliver_to_team(ALIAS_DOMAIN_ALLOW).await;
	assert_eq!(alone.messages.len(), 1, "{}", alone.output);
	assert_eq!(
		alone.messages[0].mailbox.as_deref(),
		Some("Junk"),
		"the member's domain does not list the sender: {}",
		alone.output
	);
	// The control: when every domain in reach favours the sender, it is.
	let both = deliver_to_team(BOTH_ALLOW).await;
	assert_eq!(both.messages.len(), 1, "{}", both.output);
	assert_eq!(both.messages[0].mailbox, None, "{}", both.output);
}
