use super::RecordKind;

/// Free-text description that epistle attaches to every record it creates or
/// updates, for providers whose record API has a per-record description field
/// (Cloudflare `comment`, Bunny `Comment`, Porkbun `notes`). It reads
/// `Epistle v<version>` with the version of the running binary. Every create
/// and every update writes it, and after an upgrade `relabel` rewrites the
/// label of each record that still carries an older epistle label, so the
/// panel shows the running version. On a record
/// epistle owns a text someone wrote is replaced; a record whose text is an
/// epistle label is brought up to date as well, listed as epistle's or not. No
/// other record is touched. It is a label for whoever reads the provider's panel,
/// not an ownership key: record matching still uses only type, name and, for
/// TXT, the value. Providers without such a field never receive it. Kept in
/// this one function so the text is easy to extend; it stays well under the
/// tightest documented limit (100 characters on the Cloudflare free plan).
pub fn record_description() -> String {
	format!("Epistle v{}", env!("CARGO_PKG_VERSION"))
}

/// Whether `text` is a label epistle wrote: `Epistle v` followed by a
/// `MAJOR.MINOR.PATCH` version of digits, with an optional `-pre` or `+build`
/// suffix of ASCII alphanumerics, dots and hyphens, and nothing before or
/// after it.
pub fn is_own_label(text: &str) -> bool {
	let Some(rest) = text.strip_prefix("Epistle v") else {
		return false;
	};
	let (core, suffix) = match rest.find(['-', '+']) {
		Some(at) => (&rest[..at], Some(&rest[at + 1..])),
		None => (rest, None),
	};
	let parts: Vec<&str> = core.split('.').collect();
	let numeric = parts.len() == 3
		&& parts
			.iter()
			.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
	let suffix_ok = suffix.is_none_or(|s| {
		!s.is_empty()
			&& s.bytes()
				.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
	});
	numeric && suffix_ok
}

#[cfg(test)]
mod tests {
	use super::is_own_label;

	#[test]
	fn is_own_label_accepts_only_the_epistle_version_form() {
		let cases: &[(&str, bool)] = &[
			("Epistle v1.2.3", true),
			("Epistle v0.0.0", true),
			("Epistle v10.20.300", true),
			("Epistle v1.2.3-rc.1", true),
			("Epistle v1.2.3+build-7", true),
			("Epistle v1.2.3+build+7", false),
			("Epistle v1.2.3-rc_1", false),
			("Epistle v\u{ff11}.\u{ff12}.\u{ff13}", false),
			("MAIL", false),
			("epistle", false),
			("Epistle v1.2.3 and mine", false),
			("Epistle v1.2", false),
			("Epistle v1.2.3-", false),
			("Epistle v1.2.3+", false),
			("Epistle v1.2.x", false),
			("Epistle v1..3", false),
			("Epistle v1.2.3 ", false),
			(" Epistle v1.2.3", false),
			("", false),
		];
		for (text, expected) in cases {
			assert_eq!(is_own_label(text), *expected, "label {text:?}");
		}
	}

	#[test]
	fn the_running_label_is_own() {
		assert!(is_own_label(&super::record_description()));
	}

	#[test]
	fn an_absent_label_is_not_own() {
		let absent: Option<&str> = None;
		assert!(!absent.is_some_and(is_own_label));
	}
}

/// A DNS record to publish or remove.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsRecord {
	/// Fully-qualified record name (e.g. `_dmarc.example.org`).
	pub name: String,
	/// Record type.
	pub kind: RecordKind,
	/// Record value in presentation form for its kind (raw IPv4/IPv6 for
	/// A/AAAA, target host for MX, etc.). For TXT it is the logical text,
	/// unquoted and unsplit; a value already in quoted presentation form is
	/// accepted and read back through [`crate::dns::txt::txt_logical`].
	/// Each provider encodes it for its own API and every `list` returns
	/// the logical text again.
	pub value: String,
	/// Time-to-live in seconds. Providers translate to their own semantics.
	pub ttl: u32,
	/// Whether the record is proxied through the provider's edge (Cloudflare's
	/// "orange cloud"). Providers that do not proxy (every other one
	/// epistle publishes through) ignore it on write and leave it `None`
	/// on read. Cloudflare populates it from the API's `proxied` field on
	/// `list` and always writes `proxied: false` for mail-related names,
	/// because traffic for SMTP / IMAP / POP3 / submission cannot reach
	/// epistle through the proxy.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proxied: Option<bool>,
}

impl DnsRecord {
	/// A record with `proxied: None` (the default for every non-Cloudflare
	/// provider). The convenience constructor exists so call sites that
	/// build a record by hand do not have to spell the field out; tests
	/// already build `DnsRecord` literally.
	pub fn new(
		name: impl Into<String>,
		kind: RecordKind,
		value: impl Into<String>,
		ttl: u32,
	) -> Self {
		Self {
			name: name.into(),
			kind,
			value: value.into(),
			ttl,
			proxied: None,
		}
	}
}
