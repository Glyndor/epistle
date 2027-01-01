//! Semantic validation beyond what the type system enforces.

use std::collections::HashSet;

use super::{Config, ConfigError};

mod credentials;
mod listeners;
mod validate_tenants;

mod validate_database;

mod validate_disabled_domains;
mod validate_dns_senders;
mod validate_receive_only_domains;
mod validate_send_only_domains;

mod validate_identification;

pub(crate) mod validate_addresses;

mod validate_dns_name;
pub(crate) use validate_dns_name::validate_dns_name;

/// `data_dir` is an absolute path. Also asked, by itself, before a root
/// server changes anything under it.
pub(super) fn check_data_dir(data_dir: &std::path::Path) -> Result<(), ConfigError> {
	if data_dir.as_os_str().is_empty() {
		return Err(ConfigError::Invalid("data_dir must not be empty".into()));
	}
	if !data_dir.is_absolute() {
		return Err(ConfigError::Invalid(format!(
			"data_dir \"{}\" must be an absolute path",
			data_dir.display()
		)));
	}
	Ok(())
}

/// The names of `[privileges]` are not empty. Asked with [`check_data_dir`].
pub(super) fn check_privileges(privileges: &super::Privileges) -> Result<(), ConfigError> {
	if privileges.user.trim().is_empty() {
		return Err(ConfigError::Invalid(
			"[privileges] user must not be empty".into(),
		));
	}
	if privileges
		.group
		.as_ref()
		.is_some_and(|g| g.trim().is_empty())
	{
		return Err(ConfigError::Invalid(
			"[privileges] group must not be empty when set".into(),
		));
	}
	Ok(())
}

impl Config {
	/// Validate the configuration. Any violation is an error: the server
	/// refuses to start rather than run with a questionable setup.
	pub(crate) fn validate(&self) -> Result<(), ConfigError> {
		validate_dns_name("hostname", &self.hostname)?;
		self.validate_addresses()?;
		self.validate_data_dir()?;
		self.validate_domains()?;
		self.validate_disabled_domains()?;
		self.validate_send_only_domains()?;
		self.validate_receive_only_domains()?;
		self.validate_mx_expected()?;
		self.dns.validate()?;
		self.dns_publish.validate(&self.domains)?;
		self.own_ip_blocklist.validate(&self.dnsbl_zones)?;
		self.dnsbl_health.validate()?;
		self.validate_dns_senders()?;
		self.validate_accounts()?;
		self.validate_srs()?;
		self.validate_api()?;
		self.validate_listeners()?;
		self.validate_acme()?;
		self.validate_webhook()?;
		self.validate_tenant_webhooks()?;
		self.validate_retry_schedule()?;
		self.validate_suppression()?;
		self.validate_dmarc_report_from()?;
		self.validate_reports()?;
		self.validate_audit()?;
		self.validate_privileges()?;
		self.validate_transport()?;
		self.validate_oauth()?;
		self.bans.validate().map_err(ConfigError::Invalid)?;
		self.updates.validate().map_err(ConfigError::Invalid)?;
		self.backup.validate().map_err(ConfigError::Invalid)?;
		self.validate_auth()?;
		self.validate_ldap()?;
		self.validate_antispam_llm()?;
		self.validate_scanner()?;
		self.validate_alerts()?;
		self.validate_wkd()?;
		self.validate_tenants()?;
		self.validate_antispam_scopes()?;
		self.validate_forwarding()?;
		self.validate_limit_scopes()?;
		self.validate_database()?;
		self.validate_subjectpass()?;
		self.validate_dkim()?;
		self.validate_max_recipients()?;
		self.validate_message_limits()?;
		self.calendar.validate()?;
		if let Some(external) = &self.clock_external {
			external.validate().map_err(ConfigError::Invalid)?;
		}
		self.validate_bulk_recipients()?;
		self.validate_domain_organization()
	}

	fn validate_dkim(&self) -> Result<(), ConfigError> {
		match &self.dkim {
			Some(dkim) => dkim.validate(&self.domains, &self.domain_aliases),
			None => Ok(()),
		}
	}

	fn validate_antispam_llm(&self) -> Result<(), ConfigError> {
		if let Some(llm) = &self.antispam_llm {
			llm.validate()?;
		}
		Ok(())
	}

	fn validate_subjectpass(&self) -> Result<(), ConfigError> {
		if !self.subjectpass.enabled {
			return Ok(());
		}
		self.subjectpass.validate()?;
		// SubjectPass challenges the uncertain Bayesian band; without a
		// `[database]` there is no score to test against, so enabling it
		// without a database is a logical impossibility the operator
		// should hear about at load time.
		if self.database.is_none() {
			return Err(ConfigError::Invalid(
				"[antispam] subjectpass = true requires a [database] section (the \
				 uncertain band needs the Bayesian score). Add [database] or set \
				 subjectpass = false."
					.into(),
			));
		}
		Ok(())
	}

	fn validate_oauth(&self) -> Result<(), ConfigError> {
		if let Some(oauth) = &self.oauth {
			oauth
				.validate()
				.map_err(|e| ConfigError::Invalid(e.to_string()))?;
			oauth.check_signing_pair().map_err(ConfigError::Invalid)?;
		}
		Ok(())
	}

	fn validate_ldap(&self) -> Result<(), ConfigError> {
		if let Some(ldap) = &self.ldap {
			ldap.validate().map_err(ConfigError::Invalid)?;
		}
		Ok(())
	}

	fn validate_transport(&self) -> Result<(), ConfigError> {
		for rule in &self.transport {
			rule.validate().map_err(ConfigError::Invalid)?;
		}
		// Aliases laid over the configuration file by the state file are read
		// with a note for a rule that does not load (see the overlay), so the
		// server starts and `epistle alias rules clear` can run; the tables of
		// the configuration file itself are refused. Where the aliases came
		// from decides it, not whether they differ from the file's.
		for alias in &self.alias {
			alias.validate().map_err(ConfigError::Invalid)?;
			if !self.aliases_from_state {
				alias.validate_rules().map_err(ConfigError::Invalid)?;
			}
		}
		Ok(())
	}

	fn validate_privileges(&self) -> Result<(), ConfigError> {
		self.privileges.as_ref().map_or(Ok(()), check_privileges)
	}

	fn validate_webhook(&self) -> Result<(), ConfigError> {
		match &self.webhook {
			Some(webhook) => webhook.validate_as("[webhook]"),
			None => Ok(()),
		}
	}

	fn validate_acme(&self) -> Result<(), ConfigError> {
		let Some(acme) = &self.acme else {
			return Ok(());
		};
		if !acme.directory_url.starts_with("https://") {
			return Err(ConfigError::Invalid(
				"[acme] directory_url must be an https URL".into(),
			));
		}
		if acme.domains.is_empty() {
			return Err(ConfigError::Invalid(
				"[acme] requires at least one domain".into(),
			));
		}
		// The cert's SAN list must cover names this server is
		// responsible for. `self.domains` is the set of names the
		// server accepts mail for (the delivery target); the cert
		// also has to cover `self.hostname` because that is the
		// FQDN clients connect to over SMTP/IMAP/POP3 and verify
		// against the cert during the TLS handshake. A cert that
		// does not cover the hostname is unusable for the
		// very connections the server exposes, so excluding it
		// here would reject every config that names a separate
		// `hostname` and `domains` (the documented shape).
		//
		// The public names of a hosted domain (`autoconfig.`,
		// `autodiscover.` and `mta-sts.` over it) are names this
		// server is responsible for too: the public endpoint serves
		// the client setup documents and the MTA-STS policy under
		// them, and a client verifies the certificate against the
		// name it asked for, not against the name the CNAME points
		// at.
		let mut configured: HashSet<String> = self
			.domains
			.iter()
			.map(|d| d.to_ascii_lowercase())
			.collect();
		validate_dns_name("hostname", &self.hostname)?;
		configured.insert(self.hostname.to_ascii_lowercase());
		for domain in &acme.domains {
			validate_dns_name("acme domain", domain)?;
			if !configured.contains(&domain.to_ascii_lowercase())
				&& !crate::dns::names::is_public_name(domain, &self.domains)
			{
				return Err(ConfigError::Invalid(format!(
					"[acme] domain \"{domain}\" is not a configured domain"
				)));
			}
		}
		super::acme::validate_challenge(acme, &self.dns, &self.listeners)
			.map_err(ConfigError::Invalid)
	}

	fn validate_domains(&self) -> Result<(), ConfigError> {
		if !self.listeners.is_empty() && self.domains.is_empty() {
			return Err(ConfigError::Invalid(
				"at least one entry in \"domains\" is required when listeners are configured"
					.into(),
			));
		}
		let mut seen = HashSet::new();
		for domain in &self.domains {
			validate_dns_name("domain", domain)?;
			if !seen.insert(domain.to_ascii_lowercase()) {
				return Err(ConfigError::Invalid(format!(
					"duplicate domain \"{domain}\""
				)));
			}
		}
		for (alias, target) in &self.domain_aliases {
			validate_dns_name("domain alias", alias)?;
			let alias_lc = alias.to_ascii_lowercase();
			let target_lc = target.to_ascii_lowercase();
			if !seen.contains(&target_lc) {
				return Err(ConfigError::Invalid(format!(
					"domain alias \"{alias}\" targets \"{target}\", which is not a configured domain"
				)));
			}
			if seen.contains(&alias_lc) {
				return Err(ConfigError::Invalid(format!(
					"domain alias \"{alias}\" is also a configured domain (cannot alias \
					 a real domain to \"{target}\")"
				)));
			}
			if alias_lc == target_lc {
				return Err(ConfigError::Invalid(format!(
					"domain alias \"{alias}\" cannot target itself"
				)));
			}
		}
		Ok(())
	}

	fn validate_data_dir(&self) -> Result<(), ConfigError> {
		check_data_dir(&self.data_dir)
	}

	/// Whether a listener kind is plaintext-capable: the kind runs in clear
	/// unless a `[tls]` block is configured, and is usually fronted by a TLS
	/// proxy in production. Returns `false` for kinds that always require TLS
	/// (submissions, imaps, pop3s, imap, manage-sieve) — those are rejected
	/// above on a missing `[tls]` block.
	fn plaintext_listener_warn(kind: crate::config::ListenerKind) -> bool {
		matches!(
			kind,
			crate::config::ListenerKind::Submission
				| crate::config::ListenerKind::WebDav
				| crate::config::ListenerKind::Api
				| crate::config::ListenerKind::Jmap
				| crate::config::ListenerKind::Scim
				| crate::config::ListenerKind::Oauth
				| crate::config::ListenerKind::Autoconfig
				| crate::config::ListenerKind::Metrics
		)
	}

	fn validate_alerts(&self) -> Result<(), ConfigError> {
		let mut seen = HashSet::new();
		for alert in &self.alerts {
			if !seen.insert(alert.name.as_str()) {
				return Err(ConfigError::Invalid(format!(
					"[[alerts]] name \"{}\" is declared more than once",
					alert.name
				)));
			}
			alert.validate().map_err(ConfigError::Invalid)?;
			// A rule that posts to the webhook needs a configured poster.
			if alert.webhook && self.webhook.is_none() {
				return Err(ConfigError::Invalid(format!(
					"[[alerts]] \"{}\" sets webhook = true but no [webhook] section is configured",
					alert.name
				)));
			}
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests;
