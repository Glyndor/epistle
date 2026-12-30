//! DKIM signing configuration.

use std::path::PathBuf;

use serde::Deserialize;

/// The first version of epistle that refuses to start without the dual-signing
/// pair. Before this version the server prints a single-signature warning; at
/// and after this version the configuration is rejected at load time.
pub const DKIM_RSA_REQUIRED_FROM: &str = "0.10";

/// Outbound DKIM signing material.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dkim {
	/// Selector published at `<selector>._domainkey.<domain>`. It signs
	/// every domain that has no `[[dkim.domain]]` override.
	pub selector: String,
	/// ed25519 private key, PKCS#8 PEM, paired with [`Self::selector`].
	pub key_file: PathBuf,
	/// Optional RSA selector for an additional rsa-sha256 signature (RFC 8463).
	#[serde(default)]
	pub rsa_selector: Option<String>,
	/// Optional RSA private key (PKCS#8 PEM) paired with `rsa_selector`.
	#[serde(default)]
	pub rsa_key_file: Option<PathBuf>,
	/// Deprecated. The rotation interval is now fixed at
	/// [`crate::dkim::ROTATE_INTERVAL_DAYS`] days and is no longer
	/// configurable. Retained as an `Option` so existing configs that still
	/// carry the field keep parsing under `deny_unknown_fields`; the value
	/// is ignored and a deprecation warning is logged once at startup when
	/// present. Will be removed in a future release.
	#[serde(default)]
	pub rotate_days: Option<u32>,
	/// Deprecated. The overlap window is now fixed at
	/// [`crate::dkim::ROTATE_OVERLAP_DAYS`] days and is no longer
	/// configurable. Same backward-compatibility rationale as
	/// [`Self::rotate_days`].
	#[serde(default)]
	pub rotate_overlap_days: Option<u32>,
	/// Per-domain overrides: a domain listed here signs with its own
	/// ed25519 (and optional RSA) key, so one hosted domain's key
	/// compromise or DNS mistake does not affect the others. Domains
	/// absent from this list keep using the default `[dkim]` key.
	#[serde(default)]
	pub domain: Vec<DkimDomain>,
	/// Seconds a signature stays valid after it is made. When set, every
	/// signature carries `t=` (the time it was made) and `x=` (`t=` plus this
	/// value), so a receiver stops accepting it after that. Absent (the
	/// default) writes neither tag. Bounded by `SIGNATURE_EXPIRY_MIN_SECS`
	/// and `SIGNATURE_EXPIRY_MAX_SECS` when the configuration loads.
	#[serde(default)]
	pub signature_expiry_secs: Option<u64>,
}

/// The shortest `signature_expiry_secs` accepted. A shorter signature would
/// expire while the queue still retries the mail it signs.
pub const SIGNATURE_EXPIRY_MIN_SECS: u64 = 3600;

/// The longest `signature_expiry_secs` accepted: one year.
pub const SIGNATURE_EXPIRY_MAX_SECS: u64 = 31_536_000;

/// A per-domain DKIM override: signs mail whose `d=` is `name` with
/// these keys, falling back to the configured `[dkim]` keys for every
/// other signing domain.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DkimDomain {
	/// The hosted domain the override signs for, matched against the
	/// message's `d=` without regard to case.
	pub name: String,
	/// Selector published at `<selector>._domainkey.<name>`.
	pub selector: String,
	/// ed25519 private key, PKCS#8 PEM.
	pub key_file: PathBuf,
	/// Optional RSA selector for an additional rsa-sha256 signature on
	/// mail from this domain.
	#[serde(default)]
	pub rsa_selector: Option<String>,
	/// Optional RSA private key (PKCS#8 PEM) paired with
	/// `rsa_selector`. Must be set together with `rsa_selector`, the
	/// same way the configured `[dkim]` block does.
	#[serde(default)]
	pub rsa_key_file: Option<PathBuf>,
}

impl Dkim {
	/// Warning text when only one DKIM signature is going to be produced.
	///
	/// Returns `None` when both `rsa_selector` and `rsa_key_file` are set,
	/// and the exact text of the warning otherwise. The single source of the
	/// message keeps `serve`, `config-check` and `verify-dns` from drifting;
	/// the three call sites are tested through this method instead of through
	/// their respective outputs.
	pub fn single_signature_warning(&self) -> Option<String> {
		if self.rsa_selector.is_some() && self.rsa_key_file.is_some() {
			return None;
		}
		Some(format!(
			"[dkim] signs with one key only. \
			 Receivers that verify RSA alone treat this mail as unsigned. \
			 Generate an RSA key with \"epistle dkim-keygen --rsa\", \
			 publish the TXT record \"epistle dns-records\" prints, \
			 and set rsa_selector and rsa_key_file. \
			 From version {version} the server refuses to start without them.",
			version = DKIM_RSA_REQUIRED_FROM,
		))
	}

	/// Warning text when `signature_expiry_secs` is shorter than the outbound
	/// give-up window `give_up_secs`: mail still queued after the signatures
	/// expire would bounce on a receiver that checks `x=`. `None` when the
	/// setting is absent or long enough.
	pub fn expiry_shorter_than_queue_warning(&self, give_up_secs: u64) -> Option<String> {
		let expiry = self.signature_expiry_secs?;
		if expiry >= give_up_secs {
			return None;
		}
		Some(format!(
			"[dkim] signature_expiry_secs ({expiry}) is shorter than the outbound \
			 give-up window ({give_up_secs}): mail still queued after its signature \
			 expires is refused by receivers that check x=. Raise signature_expiry_secs \
			 above queue_give_up_secs."
		))
	}

	/// The `[[dkim.domain]]` override for `name`, compared without regard
	/// to case the way the signer and the validator compare domains.
	pub fn override_for(&self, name: &str) -> Option<&DkimDomain> {
		self.domain
			.iter()
			.find(|d| d.name.eq_ignore_ascii_case(name))
	}

	/// The selectors the operator configured: the ones in `[dkim]` and the
	/// ones every `[[dkim.domain]]` entry names.
	///
	/// A rotation publishes and retires these: the configured pair signs
	/// until the first rotation replaces it, and the override's pair signs
	/// until that domain rotates. Whoever writes the records on their behalf
	/// has to accept them, so this is the list the DNS hand-off is given.
	pub fn configured_selectors(&self) -> Vec<String> {
		let mut selectors = vec![self.selector.clone()];
		selectors.extend(self.rsa_selector.clone());
		for entry in &self.domain {
			selectors.push(entry.selector.clone());
			selectors.extend(entry.rsa_selector.clone());
		}
		selectors
	}

	/// Selectors that leftover detection (`epistle dkim cleanup` and the
	/// rotation task's report) must never count as unused: the configured
	/// pair, every override's pair, and the selector an override's key file
	/// name carries when it has the `dkim-<selector>.key` shape rotated keys
	/// use. An override is not rotated, so nothing in the rotation state
	/// names it, and its record and key file would otherwise look orphaned.
	pub fn kept_selectors(&self) -> Vec<String> {
		let mut kept = self.configured_selectors();
		for entry in &self.domain {
			for file in std::iter::once(&entry.key_file).chain(entry.rsa_key_file.as_ref()) {
				let selector = file
					.file_name()
					.and_then(|name| name.to_str())
					.and_then(|name| name.strip_prefix("dkim-"))
					.and_then(|name| name.strip_suffix(".key"));
				kept.extend(selector.map(str::to_string));
			}
		}
		kept
	}
}

impl DkimDomain {
	/// The RSA pair is a single switch: a published `_domainkey` TXT
	/// without a loadable key, or a key with no TXT, is the same kind of
	/// half-configured state the configured `[dkim]` block refuses.
	pub fn rsa_pair_is_complete(&self) -> bool {
		(self.rsa_selector.is_some() && self.rsa_key_file.is_some())
			|| (self.rsa_selector.is_none() && self.rsa_key_file.is_none())
	}
}

mod sharing;
mod validate;

#[cfg(test)]
mod tests;
