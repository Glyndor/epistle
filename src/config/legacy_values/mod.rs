//! Values an older release let an operator write that a newer one refuses.
//!
//! A configuration that exists must not stop the server from starting after
//! an upgrade, because then the commands that would repair it (`stack
//! rollback`, `backup`, `restore`, `status`) fail on the same file. Each value
//! here is ignored when the file loads, with a line naming the value in the
//! file, what is done with it and what to do, which the log, `epistle
//! config-check` and `epistle status` print. `epistle init` and the commands
//! that write the file still refuse the same values.

use super::Config;
use super::srs::validate::MIN_SECRET_LEN;
use super::{non_global_ipv4_reason, non_global_ipv6_reason};
use crate::antispam::clamd::{DEFAULT_TIMEOUT_SECS, HEADROOM_BYTES};

/// The value as it is shown in a line: cut to a fixed length and with control
/// characters escaped.
fn shown(value: &str) -> String {
	format!("{:?}", crate::util::address_reason::shorten(value))
}

impl Config {
	/// Ignore a `public_ipv4` / `public_ipv6` that is not a global unicast
	/// address, and a `list_id` the list headers cannot carry, saying so.
	/// Without the address the server resolves the host name as it does when
	/// the field is not set; without the `list_id` the alias is a plain alias
	/// with no list headers. A relay field on a `direct` or `fail` rule is
	/// cleared the same way, since only a `relay` rule uses it, and so is the
	/// domain of a transport rule that matches by account.
	pub(super) fn ignore_legacy_values(&mut self) -> Vec<String> {
		let mut notes = Vec::new();
		if let Some(ip) = self.public_ipv4
			&& let Some(why) = non_global_ipv4_reason(ip)
		{
			notes.push(ignored_address("public_ipv4", ip, why));
			self.public_ipv4 = None;
		}
		if let Some(ip) = self.public_ipv6
			&& let Some(why) = non_global_ipv6_reason(ip)
		{
			notes.push(ignored_address("public_ipv6", ip, why));
			self.public_ipv6 = None;
		}
		self.adjust_clamd_limits(&mut notes);
		self.keep_short_srs_secret(&mut notes);
		for alias in &mut self.alias {
			if let Some(list_id) = &alias.list_id
				&& !super::usable_list_id(list_id)
			{
				notes.push(format!(
					"alias {}: list_id {} in the file cannot go between the angle brackets of a \
					 List-Id field (it needs to be a dot-atom such as \"team.example.org\"), so \
					 it is ignored and the alias sends no list headers. Write a valid list_id or \
					 remove the line",
					shown(&alias.address),
					shown(list_id),
				));
				alias.list_id = None;
			}
		}
		for rule in &mut self.transport {
			if let Some(domain) = rule.clear_redundant_domain() {
				notes.push(format!(
					"transport rule for account {} sets domain {} as well, and a rule matches by \
					 account or by domain: the domain is ignored and the rule matches by account. \
					 Remove the domain from the file",
					shown(rule.account.as_deref().unwrap_or_default()),
					shown(&domain),
				));
			}
			let kind = match rule.kind {
				crate::config::TransportKind::Fail => "fail",
				_ => "direct",
			};
			let target = match (&rule.account, &rule.domain) {
				(Some(account), _) => format!("for account {}", shown(account)),
				(None, Some(domain)) => format!("for domain {}", shown(domain)),
				(None, None) => "for every recipient".to_string(),
			};
			let fields = rule.clear_relay_fields();
			if !fields.is_empty() {
				notes.push(format!(
					"transport rule {target} is kind = \"{kind}\" and sets {}, which only a relay \
					 uses: those fields are ignored and the rule sends as it would without them. \
					 Set kind = \"relay\" or remove the fields",
					fields.join(", "),
				));
			}
		}
		notes
	}
}

impl Config {
	/// With a clamd socket, a size below the room for the server's own headers
	/// or a zero deadline would switch the scanner off: the nearest valid
	/// size, and the default deadline, are used instead.
	fn adjust_clamd_limits(&mut self, notes: &mut Vec<String>) {
		if self.antispam.clamd_socket.is_none() {
			return;
		}
		if self.antispam.clamd_max_bytes < HEADROOM_BYTES {
			notes.push(format!(
				"[antispam] clamd_max_bytes is {} in the file, too small to hold the headers the \
				 server adds, so {HEADROOM_BYTES} is used. Write a larger value or remove the key",
				self.antispam.clamd_max_bytes,
			));
			self.antispam.clamd_max_bytes = HEADROOM_BYTES;
		}
		if self.antispam.clamd_timeout_secs == 0 {
			notes.push(format!(
				"[antispam] clamd_timeout_secs is 0 in the file, which would end every exchange at \
				 once, so the default of {DEFAULT_TIMEOUT_SECS} seconds is used. Write a value of \
				 at least 1 or remove the key"
			));
			self.antispam.clamd_timeout_secs = DEFAULT_TIMEOUT_SECS;
		}
	}

	/// An empty or short `srs_secret` stays in use, as before: the addresses
	/// already rewritten in mail on its way are signed with it, and a secret
	/// made here would refuse their bounces. The line never shows it.
	fn keep_short_srs_secret(&mut self, notes: &mut Vec<String>) {
		let Some(length) = self.srs_secret.as_ref().map(String::len) else {
			return;
		};
		if length >= MIN_SECRET_LEN {
			return;
		}
		self.kept_short_srs_secret = true;
		let what = match length {
			0 => "empty, so anyone can compute",
			_ => "short enough to be guessed, so someone else can forge",
		};
		notes.push(format!(
			"srs_secret in the file is {what} the signature of a rewritten sender address. It is \
			 still used, as before, because mail already forwarded is signed with it. Write a \
			 secret of at least {MIN_SECRET_LEN} characters; bounces of mail forwarded under \
			 this one will then no longer be accepted"
		));
	}
}

fn ignored_address<T: std::fmt::Display>(field: &str, ip: T, why: &str) -> String {
	format!(
		"{field} \"{ip}\" in the file is {why}, so it is ignored and the server acts as if \
		 {field} were not set. Write a global unicast address there, or remove the line"
	)
}

#[cfg(test)]
mod tests;
