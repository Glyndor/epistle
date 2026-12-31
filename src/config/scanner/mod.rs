//! Settings for the Unix socket content scanner, plus the Bayesian
//! thresholds that decide on their own without consulting the LLM hook.

use std::path::PathBuf;

use serde::Deserialize;

use super::{Config, ConfigError};

mod inbound;
use crate::antispam::clamd::{DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT_SECS, HEADROOM_BYTES};
use crate::antispam::hook::HookVerdict;
pub use inbound::{
	DEFAULT_GREYLIST_LIFETIME_SECS, DEFAULT_HOOK_TIMEOUT_SECS, DEFAULT_REPUTATION_HALF_LIFE_DAYS,
	DEFAULT_REPUTATION_MIN_OBSERVATIONS,
};

/// Action to apply when clamd reports a signature.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClamdOnFound {
	/// Accept into the Rejects mailbox.
	#[default]
	Quarantine,
	/// Reject the message during SMTP delivery.
	Reject,
}

impl From<ClamdOnFound> for HookVerdict {
	fn from(value: ClamdOnFound) -> Self {
		match value {
			ClamdOnFound::Quarantine => Self::Quarantine,
			ClamdOnFound::Reject => Self::Reject,
		}
	}
}

/// What happens to a message when clamd cannot scan it: the socket is
/// missing, the exchange times out, or the reply is broken.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClamdOnError {
	/// Accept the message unscanned. The default for a configuration that
	/// does not name the key, so an upgrade keeps how mail flowed.
	#[default]
	Accept,
	/// Answer with a temporary failure (`451 4.7.1`), so the sender retries
	/// and nothing passes unscanned while clamd is down.
	Defer,
}

/// Score above which unauthenticated inbound mail is delivered to the
/// recipient's Junk mailbox with `X-Spam-Status: Yes` and the score in
/// `X-Spam-Score`. The default (`0.95`) is high enough that a corpus only
/// modestly trained on spam cannot trip it: a token needs to be very
/// strongly correlated with spam across many training messages for the
/// Graham combiner to land that high.
pub const DEFAULT_BAYES_JUNK_AT: f64 = 0.95;

/// The `[antispam]` section, with clamd disabled unless a socket is set.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Antispam {
	/// Unix socket shared with clamd, such as `/run/clamav/clamd.sock`.
	pub clamd_socket: Option<PathBuf>,
	/// Verdict on detection, defaulting to quarantine.
	pub clamd_on_found: ClamdOnFound,
	/// What a failed scan does: accept unscanned (default) or defer.
	pub clamd_on_error: ClamdOnError,
	/// Deadline for the entire exchange, in seconds (default 30).
	pub clamd_timeout_secs: u64,
	/// Maximum message size to send, in bytes (default 25 MiB).
	pub clamd_max_bytes: usize,
	/// Scan what this server's own accounts submit (SMTP after AUTH,
	/// `/api/v1/send`, JMAP `EmailSubmission/set`) and refuse a detection,
	/// whatever `clamd_on_found` says for inbound mail. Default `true`;
	/// it has an effect only when `clamd_socket` is set.
	pub scan_authenticated: bool,
	/// The probability in `[0.0, 1.0]` at or above which an
	/// unauthenticated message is delivered to the recipient's Junk
	/// mailbox with `X-Spam-Status: Yes` and the score in
	/// `X-Spam-Score`. Default `0.95`. A corpus below
	/// `MIN_TRUSTED_MESSAGES` on either side never decides anything
	/// (the historical "only score on trained data" guard), so an
	/// empty corpus cannot junk every message.
	pub bayes_junk_at: f64,
	/// The probability in `[0.0, 1.0]` at or above which an
	/// unauthenticated message is rejected with `550 5.7.1` during the
	/// DATA phase. Optional: when unset, the threshold is off (the
	/// default behaviour, which only delivers to Junk). When set, it
	/// must be at least `bayes_junk_at` so the rejected band is a
	/// subset of the junked one and the wiring does not have to pick
	/// between two disposals for the same score.
	pub bayes_reject_at: Option<f64>,
	/// Allow and deny lists of senders and recipients for the whole
	/// server; `[[antispam_scope]]` adds lists per tenant, domain and
	/// account.
	pub senders: crate::config::SenderLists,
	/// What a failed call to `scanner_hook_url` does: accept the message
	/// unscanned (the default) or answer with a temporary failure
	/// (`451 4.7.1`), as `clamd_on_error` does for clamd.
	pub scanner_hook_on_error: ClamdOnError,
	/// Deadline of one `scanner_hook_url` call, in seconds, from 1 to 120
	/// (default 30). The sender's connection waits for it.
	pub scanner_hook_timeout_secs: u64,
	/// Longest IPv4 prefix kept apart by greylisting: clients in the same
	/// prefix share one triplet. From 24 to 32 (default 32, one address).
	pub greylist_mask_v4: u8,
	/// The same for IPv6, from 48 to 128 (default 128, one address); `64`
	/// treats a whole subscriber network as one client.
	pub greylist_mask_v6: u8,
	/// How long a greylist triplet is remembered, in seconds, from 3600 to
	/// 2592000 (default 86400). Longer than every greylist delay.
	pub greylist_lifetime_secs: u64,
	/// Whether the sender-domain reputation screen runs when `[database]`
	/// exists (default `true`). `false` neither records nor consults it.
	pub reputation: bool,
	/// Observations a sender domain needs before its reputation is judged,
	/// from 3 to 1000 (default 3). Fewer would quarantine a domain on a
	/// single bad message.
	pub reputation_min_observations: u32,
	/// Days after which a reputation tally has lost half its weight, from 1 to
	/// 365 (default 30). The tally of a domain that was compromised recovers
	/// on this schedule. Server only.
	pub reputation_half_life_days: u32,
	/// Domains whose reputation is kept per full sender address rather than
	/// per domain, so one provider shared by many senders is not judged as one
	/// sender. An entry is a domain, or `*.example.net` for its subdomains.
	/// Compared in lower case. Server only, empty by default.
	pub reputation_shared_domains: Vec<String>,
}

impl Default for Antispam {
	fn default() -> Self {
		Self {
			clamd_socket: None,
			clamd_on_found: ClamdOnFound::Quarantine,
			clamd_on_error: ClamdOnError::Accept,
			clamd_timeout_secs: DEFAULT_TIMEOUT_SECS,
			clamd_max_bytes: DEFAULT_MAX_BYTES,
			scan_authenticated: true,
			bayes_junk_at: DEFAULT_BAYES_JUNK_AT,
			bayes_reject_at: None,
			senders: crate::config::SenderLists::default(),
			scanner_hook_on_error: ClamdOnError::Accept,
			scanner_hook_timeout_secs: DEFAULT_HOOK_TIMEOUT_SECS,
			greylist_mask_v4: 32,
			greylist_mask_v6: 128,
			greylist_lifetime_secs: DEFAULT_GREYLIST_LIFETIME_SECS,
			reputation: true,
			reputation_min_observations: DEFAULT_REPUTATION_MIN_OBSERVATIONS,
			reputation_half_life_days: DEFAULT_REPUTATION_HALF_LIFE_DAYS,
			reputation_shared_domains: Vec::new(),
		}
	}
}

impl Config {
	pub(super) fn validate_scanner(&self) -> Result<(), ConfigError> {
		if self.scanner_hook_url.is_some() && self.antispam.clamd_socket.is_some() {
			return Err(ConfigError::Invalid(
				"clamd_socket and scanner_hook_url cannot be set together: only one scanner per server"
					.into(),
			));
		}
		if !(0.0..=1.0).contains(&self.antispam.bayes_junk_at) {
			return Err(ConfigError::Invalid(format!(
				"[antispam] bayes_junk_at must be in [0.0, 1.0]: {}",
				self.antispam.bayes_junk_at
			)));
		}
		if let Some(reject) = self.antispam.bayes_reject_at {
			if !(0.0..=1.0).contains(&reject) {
				return Err(ConfigError::Invalid(format!(
					"[antispam] bayes_reject_at must be in [0.0, 1.0]: {reject}"
				)));
			}
			if reject < self.antispam.bayes_junk_at {
				return Err(ConfigError::Invalid(format!(
					"[antispam] bayes_reject_at ({reject}) must be at least bayes_junk_at ({}) so the rejected band is a subset of the junked one",
					self.antispam.bayes_junk_at
				)));
			}
		}
		// A size below the room for the server's own headers, or a zero
		// deadline, switches clamd off in practice: no message is sent, or
		// every exchange ends at once, and under accept each message passes
		// unscanned.
		if self.antispam.clamd_socket.is_some() {
			if self.antispam.clamd_max_bytes < HEADROOM_BYTES {
				return Err(ConfigError::Invalid(format!(
					"[antispam] clamd_max_bytes ({}) must be at least {HEADROOM_BYTES}: a smaller \
					 limit cannot hold the headers the server adds, and with clamd_on_error = \
					 \"accept\" a message over the limit passes unscanned; remove the key for the \
					 default",
					self.antispam.clamd_max_bytes
				)));
			}
			if self.antispam.clamd_timeout_secs == 0 {
				return Err(ConfigError::Invalid(
					"[antispam] clamd_timeout_secs must be at least 1: a zero deadline ends every \
					 exchange at once, and with clamd_on_error = \"accept\" every message passes \
					 unscanned; remove the key for the default"
						.into(),
				));
			}
		}
		// Defer promises that nothing passes unscanned. A message over
		// `clamd_max_bytes` is never sent to clamd, so every message the
		// server accepts has to fit under it once the server has added its
		// own headers.
		let largest = match self.max_message_size.unwrap_or(0) {
			0 => crate::smtp::session::MAX_MESSAGE_SIZE as u64,
			size => size,
		};
		if self.antispam.clamd_socket.is_some()
			&& self.antispam.clamd_on_error == ClamdOnError::Defer
			&& largest + HEADROOM_BYTES as u64 > self.antispam.clamd_max_bytes as u64
		{
			return Err(ConfigError::Invalid(format!(
				"[antispam] clamd_on_error = \"defer\" needs clamd_max_bytes ({}) of at least \
				 max_message_size ({largest}) plus {HEADROOM_BYTES} for the headers the server adds: \
				 a larger message would not be scanned",
				self.antispam.clamd_max_bytes
			)));
		}
		self.validate_inbound_antispam()?;
		// The attachment policy is the other content screen.
		self.validate_attachments()
	}
}

#[cfg(test)]
mod tests;
