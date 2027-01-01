//! Outbound transport routing: how mail leaves the server.
//!
//! Each `[[transport]]` rule matches by sender account, recipient domain, or
//! (when neither is set) everything, and selects how to deliver: `direct` (MX
//! lookup, the default), `relay` to a fixed smarthost (optionally over STARTTLS
//! or implicit TLS, with SMTP AUTH, and/or through a SOCKS5 proxy — covering
//! submission and plain relay), or `fail` (refuse). Most-specific match wins: account, then
//! domain, then catch-all.

use serde::{Deserialize, Serialize};

/// How a matched transport delivers mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
	/// Resolve the recipient's MX and connect directly (the default).
	#[default]
	Direct,
	/// Hand off to a fixed smarthost.
	Relay,
	/// Refuse to send (fail closed).
	Fail,
}

/// How the connection to a smarthost is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RelayTls {
	/// The session starts in clear and must upgrade with STARTTLS.
	Starttls,
	/// TLS from the first byte (RFC 8314), usually on port 465.
	Implicit,
	/// STARTTLS when the smarthost offers it, in clear otherwise.
	Opportunistic,
}

/// One outbound transport rule.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
	/// Match mail sent by this local account (the envelope sender's local part).
	#[serde(default)]
	pub account: Option<String>,
	/// Match mail to this recipient domain.
	#[serde(default)]
	pub domain: Option<String>,
	/// How to deliver matched mail.
	#[serde(default)]
	pub kind: TransportKind,
	/// Smarthost host (required for `relay`).
	#[serde(default)]
	pub host: Option<String>,
	/// Smarthost port (required for `relay`).
	#[serde(default)]
	pub port: Option<u16>,
	/// The older spelling of `tls`: `true` is `"starttls"`, `false` or absent
	/// `"opportunistic"`. A rule writes one of the two keys, not both.
	#[serde(default)]
	pub starttls: Option<bool>,
	/// How the connection to a relay is encrypted; see [`Self::tls_mode`].
	#[serde(default)]
	pub tls: Option<RelayTls>,
	/// SMTP AUTH username for the relay (submission). Requires `tls` to be
	/// `"starttls"` or `"implicit"`.
	#[serde(default)]
	pub username: Option<String>,
	/// SMTP AUTH password for the relay.
	#[serde(default)]
	pub password: Option<String>,
	/// `host:port` of a SOCKS5 proxy to reach the smarthost through.
	#[serde(default)]
	pub socks_proxy: Option<String>,
	/// With `false` the rule stays in the file but is never selected, so mail
	/// goes by the next rule that matches, or direct. Only a `relay` rule may
	/// be switched off: `fail` is a refusal that must not lapse quietly.
	#[serde(default = "default_enabled")]
	pub enabled: bool,
}

const fn default_enabled() -> bool {
	true
}

impl std::fmt::Debug for Transport {
	// Every other field is not a secret, so it is printed verbatim; only the
	// relay's SMTP AUTH password is redacted. A relaying server prints its
	// rules to the log on startup and on reload, and a literal password is
	// the obvious thing that should not reach that sink.
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Transport")
			.field("account", &self.account)
			.field("domain", &self.domain)
			.field("kind", &self.kind)
			.field("host", &self.host)
			.field("port", &self.port)
			.field("starttls", &self.starttls)
			.field("tls", &self.tls)
			.field("username", &self.username)
			.field("password", &self.password.as_ref().map(|_| "***"))
			.field("socks_proxy", &self.socks_proxy)
			.field("enabled", &self.enabled)
			.finish()
	}
}

/// Match specificity, most specific first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Specificity {
	/// Catch-all (neither account nor domain set).
	Any,
	/// Matched the recipient domain.
	Domain,
	/// Matched the sender account.
	Account,
}

impl Transport {
	/// Clear the relay fields of a `direct` or `fail` rule, which only a
	/// `relay` uses, and return the names of those that were set.
	pub(crate) fn clear_relay_fields(&mut self) -> Vec<&'static str> {
		if self.kind == TransportKind::Relay {
			return Vec::new();
		}
		let mut set = Vec::new();
		if self.host.take().is_some() {
			set.push("host");
		}
		if self.port.take().is_some() {
			set.push("port");
		}
		if self.starttls.take() == Some(true) {
			set.push("starttls");
		}
		if self.tls.take().is_some() {
			set.push("tls");
		}
		if self.username.take().is_some() {
			set.push("username");
		}
		if self.password.take().is_some() {
			set.push("password");
		}
		if self.socks_proxy.take().is_some() {
			set.push("socks_proxy");
		}
		set
	}

	/// Drop the domain of a rule that matches by account and by domain, and
	/// return it: the matcher reads the account alone.
	pub(crate) fn clear_redundant_domain(&mut self) -> Option<String> {
		self.account.as_ref()?;
		self.domain.take()
	}

	/// How specifically this rule matches the given sender account and
	/// recipient domain, or `None` if it does not match.
	fn specificity(
		&self,
		sender_account: Option<&str>,
		recipient_domain: &str,
	) -> Option<Specificity> {
		if let Some(account) = &self.account {
			return match sender_account {
				Some(sender) if sender.eq_ignore_ascii_case(account) => Some(Specificity::Account),
				_ => None,
			};
		}
		if let Some(domain) = &self.domain {
			return recipient_domain
				.eq_ignore_ascii_case(domain)
				.then_some(Specificity::Domain);
		}
		Some(Specificity::Any)
	}

	/// How a relay rule encrypts its connection: `tls` when written, else
	/// what `starttls` means.
	pub fn tls_mode(&self) -> RelayTls {
		self.tls.unwrap_or(match self.starttls {
			Some(true) => RelayTls::Starttls,
			_ => RelayTls::Opportunistic,
		})
	}

	/// What the operator is told about a relay on a port that is normally
	/// spoken the other way. The rule still loads and is used as written.
	pub(crate) fn port_pairing_warning(&self) -> Option<String> {
		if self.kind != TransportKind::Relay {
			return None;
		}
		let (port, written) = match (self.port?, self.tls_mode()) {
			(465, RelayTls::Starttls) => (465, "starttls"),
			(587, RelayTls::Implicit) => (587, "implicit"),
			_ => return None,
		};
		let host = self.host.as_deref().unwrap_or("-");
		Some(format!(
			"[[transport]] relay {host}:{port} uses tls = \"{written}\": the usual pairing is \
			 port 465 with tls = \"implicit\" and port 587 with tls = \"starttls\""
		))
	}

	/// The name the queue holds this relay under after it refused `AUTH`:
	/// the smarthost and, for a rule that matches part of the mail, what it
	/// matches, so that rules with accounts of their own on one smarthost are
	/// held apart.
	pub fn hold_name(&self) -> String {
		let mut name = format!(
			"{}:{}",
			self.host.as_deref().unwrap_or_default(),
			self.port.unwrap_or(0)
		);
		if let Some(account) = &self.account {
			name = format!("{name} account={account}");
		}
		if let Some(domain) = &self.domain {
			name = format!("{name} domain={domain}");
		}
		name
	}

	/// Validate the fields of a rule belong together: a rule matches by account
	/// or by domain, not both; a `relay` rule has a host and port, and AUTH is
	/// only used over STARTTLS (credentials never cross plaintext); and the
	/// relay fields appear only on a `relay` rule.
	pub fn validate(&self) -> Result<(), String> {
		if !self.enabled && self.kind != TransportKind::Relay {
			return Err(
				"only a relay transport can be switched off with enabled = false; \
				 remove a fail or direct rule instead"
					.into(),
			);
		}
		if self.account.is_some() && self.domain.is_some() {
			return Err(
				"a transport rule matches by account or by domain, not both: remove one of them"
					.into(),
			);
		}
		if self.kind == TransportKind::Relay {
			if self.host.is_none() || self.port.is_none() {
				return Err("relay transport needs host and port".into());
			}
			if self.tls.is_some() && self.starttls.is_some() {
				return Err(
					"a relay transport takes tls or starttls, not both: keep tls and remove \
					 starttls"
						.into(),
				);
			}
			if self.username.is_some() && self.tls_mode() == RelayTls::Opportunistic {
				return Err(
					"relay AUTH requires tls = \"starttls\" or \"implicit\" (no plaintext \
					 credentials)"
						.into(),
				);
			}
		} else {
			let set: Vec<&str> = [
				("host", self.host.is_some()),
				("port", self.port.is_some()),
				("starttls", self.starttls == Some(true)),
				("tls", self.tls.is_some()),
				("username", self.username.is_some()),
				("password", self.password.is_some()),
				("socks_proxy", self.socks_proxy.is_some()),
			]
			.into_iter()
			.filter(|(_, set)| *set)
			.map(|(field, _)| field)
			.collect();
			if !set.is_empty() {
				return Err(format!(
					"{} set on a rule that is not a relay: only `kind = \"relay\"` takes them; \
					 set the kind or remove them",
					set.join(", ")
				));
			}
		}
		Ok(())
	}
}

/// Select the transport rule for a delivery: most-specific match (account >
/// domain > catch-all), or `None` for the built-in direct default.
pub fn select<'a>(
	rules: &'a [Transport],
	sender_account: Option<&str>,
	recipient_domain: &str,
) -> Option<&'a Transport> {
	rules
		.iter()
		.filter(|rule| rule.enabled)
		.filter_map(|rule| {
			rule.specificity(sender_account, recipient_domain)
				.map(|spec| (spec, rule))
		})
		.max_by_key(|(spec, _)| *spec)
		.map(|(_, rule)| rule)
}

#[cfg(test)]
mod tests;
