//! An RFC 2136 DNS provider (dynamic update, TSIG-authenticated). epistle sends
//! DNS UPDATE messages (opcode 5) over TCP to the nameserver `host:port`
//! configured in `[dns].endpoint`, authenticated with TSIG (RFC 8945). This is
//! the wire format the protocol prescribes; there is no HTTP API to wrap.
//!
//! Records epistle publishes — A, AAAA, TXT, CNAME, TLSA, MX, SRV and CAA —
//! are each encoded into their own RDATA type. MX and SRV carry the extra
//! fields the wire format demands (preference; priority, weight and port),
//! parsed out of the record value. TXT values are emitted as one or more
//! character-strings, each at most 255 octets, with long values split on
//! character boundaries (RFC 1035 §3.3.14). Resolvers concatenate the
//! strings back into one logical record.
//!
//! ## Upsert / delete semantics
//!
//! The provider follows the contract spelled out at
//! [`crate::dns::provider::DnsProvider`]:
//!
//! - For every record kind other than TXT, `upsert` is the pair
//!   `delete RRset (name,type)` + `add record` in the update section of
//!   one message. Class ANY (per RFC 2136 §2.5.2) removes every record
//!   of the type at the owner before the add runs; epistle owns those
//!   names, so a write replaces the whole set. A **delete** is a single
//!   `delete RRset` (class ANY, TTL 0, empty RDATA), idempotent by
//!   definition, the server answers NOERROR whether or not the RRset
//!   existed.
//! - For TXT, the contract is record-level. `upsert` deletes only the
//!   TXT with the same purpose (version tag) and leaves the others
//!   alone. A TXT with a known tag is removed with `class NONE` +
//!   matching RDATA; a TXT without a tag matches only an identical
//!   value. A `delete` with a value uses `class NONE` with that
//!   RDATA; a `delete` with an empty value uses `class ANY` (the
//!   DKIM rotator's retire-an-entire-selector path).
//!
//! Tracking which TXT values are currently published needs a view of
//! the zone. RFC 2136 only defines UPDATE, not query, so the provider
//! keeps a local cache of the TXT values it has written. The cache is
//! populated by the provider's own writes (and by a test seed); if
//! records were modified by other clients between two epistle
//! operations, the cache will be stale and an `upsert` may miss a
//! same-purpose match, leaving the previous TXT alongside the new one.
//! That is a known limitation; the alternative would be a full DNS
//! query client, which RFC 2136 does not require.
//!
//! **List is not implemented.** RFC 2136 defines UPDATE, not query;
//! enumerating a zone needs a separate connection and a query per name
//! the provider has no way to know about. The trait's `list` is
//! documented as "lo que epistle gestiona" and the closest API is
//! per-name normal queries, which this provider cannot perform (it only
//! has an UPDATE client, not a full resolver). `list` therefore returns
//! [`ProviderError::Unsupported`].
//!
//! Authentication uses the `token` field as the base64 TSIG key (the
//! secret bytes the server stores); `key_name` is the TSIG key name, and
//! `algorithm` selects the HMAC. We support `hmac-sha256` (default),
//! `hmac-sha384` and `hmac-sha512` — the algorithms for which hickory
//! has working crypto. `hmac-sha1` / `hmac-sha224` / `hmac-md5` are
//! not supported by hickory's TSIG implementation and would fail at
//! sign time.

use std::collections::HashMap;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hickory_resolver::proto::op::{
	Message, MessageType, OpCode, Query, ResponseCode, UpdateMessage,
};
use hickory_resolver::proto::rr::{
	DNSClass, Name, RData, Record, RecordType, TSigner,
	rdata::tlsa::{CertUsage, Matching, Selector},
	rdata::tsig::TsigAlgorithm,
	rdata::{CAA, CNAME, MX, SMIMEA, SRV, TLSA, TXT},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::dns::provider::{
	DnsProvider, DnsRecord, ProviderError, RecordKind, ScopedSecret, parse_srv, same_txt_purpose,
};
use crate::dns::txt::{same_txt_value, txt_character_strings, txt_logical};

/// Default TSIG fudge (RFC 8945 §5.2 — maximum tolerance between client
/// and server clocks). Five minutes mirrors what most resolvers accept.
const TSIG_FUDGE_SECONDS: u16 = 300;

type Op<'a> = Pin<Box<dyn Future<Output = Result<(), ProviderError>> + Send + 'a>>;
type ListOp<'a> = Pin<Box<dyn Future<Output = Result<Vec<DnsRecord>, ProviderError>> + Send + 'a>>;

/// An RFC 2136-backed DNS provider. Holds the TSIG credentials and the
/// nameserver `host:port` (set by `with_endpoint` in tests).
pub struct Rfc2136Provider {
	secret: ScopedSecret,
	signer: TSigner,
	endpoint: String,
	/// TXT values the provider has published at each owner, keyed by
	/// the lowercased FQDN, stored as logical values. Used to decide which same-purpose records
	/// a TXT upsert must delete with `class NONE` before adding the
	/// new value; see the module doc for the limitation when other
	/// clients have written the zone.
	txt_cache: Arc<Mutex<HashMap<String, Vec<String>>>>,
}

impl Rfc2136Provider {
	/// Build a provider with explicit TSIG parts. The key bytes are
	/// base64-decoded from the secret's token (RFC 8945 §4.1 — keys are
	/// shared as base64 in zone configuration files like BIND).
	///
	/// `algorithm` is one of `hmac-sha256` (default when `None`),
	/// `hmac-sha384`, `hmac-sha512`. Other names fail at build time,
	/// before any network call.
	pub fn new(
		secret: ScopedSecret,
		key_name: &str,
		algorithm: Option<&str>,
		endpoint: &str,
	) -> Result<Self, ProviderError> {
		let key = decode_key(secret.token())?;
		let algorithm = match algorithm.unwrap_or("hmac-sha256") {
			"hmac-sha256" => TsigAlgorithm::HmacSha256,
			"hmac-sha384" => TsigAlgorithm::HmacSha384,
			"hmac-sha512" => TsigAlgorithm::HmacSha512,
			other => {
				return Err(ProviderError::Remote(format!(
					"unsupported TSIG algorithm: {other}"
				)));
			}
		};
		let signer_name = Name::from_ascii(key_name)
			.map_err(|e| ProviderError::Remote(format!("invalid TSIG key name: {e}")))?;
		let signer = TSigner::new(key, algorithm, signer_name, TSIG_FUDGE_SECONDS)
			.map_err(|e| ProviderError::Remote(format!("TSIG init failed: {e}")))?;
		Ok(Rfc2136Provider {
			secret,
			signer,
			endpoint: endpoint.to_string(),
			txt_cache: Arc::new(Mutex::new(HashMap::new())),
		})
	}

	/// Point the provider at an alternate endpoint (tests). `host:port`.
	pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
		self.endpoint = endpoint.into();
		self
	}

	/// Replace the TXT cache with `cache`. Used by the test suite
	/// to simulate a zone that already has records the provider has
	/// not yet seen, so the contract tests can check the wire shape
	/// the provider emits when it knows what is in the zone. Not
	/// part of the runtime API.
	#[cfg(test)]
	pub(super) fn with_cache(self, cache: HashMap<String, Vec<String>>) -> Self {
		*self.txt_cache.lock().unwrap() = cache;
		self
	}

	/// Reject a record whose owner name is outside the secret's zone,
	/// before any network call. Mirrors the check the HTTP providers
	/// perform.
	fn authorize(&self, record: &DnsRecord) -> Result<(), ProviderError> {
		if self.secret.authorizes(&record.name) {
			Ok(())
		} else {
			Err(ProviderError::Auth)
		}
	}

	/// The zone and the owner name of `record`, as DNS names.
	fn zone_and_name(&self, record: &DnsRecord) -> Result<(Name, Name), ProviderError> {
		let zone = Name::from_ascii(self.secret.zone())
			.map_err(|e| ProviderError::Remote(format!("invalid zone: {e}")))?;
		let name = Name::from_ascii(record.name.trim_end_matches('.'))
			.map_err(|e| ProviderError::Remote(format!("invalid name: {e}")))?;
		Ok((zone, name))
	}
}

impl DnsProvider for Rfc2136Provider {
	fn upsert(&self, _zone: &str, record: DnsRecord) -> Op<'_> {
		Box::pin(crate::dns::providers::within(async move {
			self.authorize(&record)?;
			let zone = Name::from_ascii(self.secret.zone())
				.map_err(|e| ProviderError::Remote(format!("invalid zone: {e}")))?;
			let name = Name::from_ascii(record.name.trim_end_matches('.'))
				.map_err(|e| ProviderError::Remote(format!("invalid name: {e}")))?;
			let message = if record.kind == RecordKind::Txt {
				let name_key = record.name.to_ascii_lowercase();
				let cached = {
					let g = self.txt_cache.lock().unwrap();
					g.get(&name_key).cloned().unwrap_or_default()
				};
				Self::build_txt_update_message(&zone, &name, record.ttl, &record.value, &cached)?
			} else {
				Self::build_update_message(&zone, &name, &record.kind, &record.value, record.ttl)?
			};
			self.send_update(message).await?;
			if record.kind == RecordKind::Txt {
				let name_key = record.name.to_ascii_lowercase();
				let mut g = self.txt_cache.lock().unwrap();
				let entry = g.entry(name_key).or_default();
				entry.retain(|v| !same_txt_purpose(v, &record.value));
				entry.push(txt_logical(&record.value));
			}
			Ok(())
		}))
	}
	/// Strict by value: a value-bearing TXT is removed only when
	/// `same_txt_value` matches, and a value-bearing SMIMEA only its own
	/// record (a `class NONE` delete with that RDATA).
	fn delete_exact(&self, zone: &str, record: DnsRecord) -> Op<'_> {
		let smimea = matches!(&record.kind, RecordKind::Other(token) if token == "SMIMEA");
		if record.value.is_empty() || !(record.kind == RecordKind::Txt || smimea) {
			return Box::pin(async { Err(ProviderError::Unsupported) });
		}
		if record.kind == RecordKind::Txt {
			return self.delete(zone, record);
		}
		Box::pin(crate::dns::providers::within(async move {
			self.authorize(&record)?;
			let (zone, name) = self.zone_and_name(&record)?;
			let message =
				Self::build_value_delete_message(&zone, &name, &record.kind, &record.value)?;
			self.send_update(message).await
		}))
	}
	fn delete(&self, _zone: &str, record: DnsRecord) -> Op<'_> {
		Box::pin(crate::dns::providers::within(async move {
			self.authorize(&record)?;
			let (zone, name) = self.zone_and_name(&record)?;
			let message = if record.kind == RecordKind::Txt {
				Self::build_txt_delete_message(&zone, &name, &record.value)?
			} else {
				Self::build_delete_message(&zone, &name, &record.kind)?
			};
			self.send_update(message).await?;
			if record.kind == RecordKind::Txt {
				let name_key = record.name.to_ascii_lowercase();
				let mut g = self.txt_cache.lock().unwrap();
				if record.value.is_empty() {
					g.remove(&name_key);
				} else {
					if let Some(entry) = g.get_mut(&name_key) {
						entry.retain(|v| !same_txt_value(v, &record.value));
					}
				}
			}
			Ok(())
		}))
	}
	fn list(&self, _zone: &str) -> ListOp<'_> {
		// RFC 2136 only defines UPDATE; the nameserver's record set is
		// not enumerable through UPDATE. Returning Unsupported signals
		// callers that drift detection against this provider is
		// impossible.
		Box::pin(async move { Err(ProviderError::Unsupported) })
	}
}

/// Decode the TSIG key from base64. RFC 8945 §4.1 keys are shared out of
/// band; in BIND-style configs they appear base64-encoded. An invalid
/// value here is a config error, not a network one.
fn decode_key(encoded: &str) -> Result<Vec<u8>, ProviderError> {
	base64::engine::general_purpose::STANDARD
		.decode(encoded.trim())
		.map_err(|e| ProviderError::Remote(format!("TSIG key is not valid base64: {e}")))
}

/// Build an [`RData`] for one of the supported kinds.
fn record_rdata(kind: &RecordKind, value: &str) -> Result<RData, ProviderError> {
	match kind {
		RecordKind::A => {
			let addr: std::net::Ipv4Addr = value
				.parse()
				.map_err(|e| ProviderError::Remote(format!("bad IPv4: {e}")))?;
			Ok(RData::A(addr.into()))
		}
		RecordKind::Aaaa => {
			let addr: std::net::Ipv6Addr = value
				.parse()
				.map_err(|e| ProviderError::Remote(format!("bad IPv6: {e}")))?;
			Ok(RData::AAAA(addr.into()))
		}
		RecordKind::Cname => {
			let target = Name::from_ascii(value.trim_end_matches('.'))
				.map_err(|e| ProviderError::Remote(format!("bad CNAME target: {e}")))?;
			Ok(RData::CNAME(CNAME(target)))
		}
		RecordKind::Txt => {
			// The wire RDATA is one or more length-prefixed
			// character-strings of at most 255 octets (RFC 1035
			// §3.3 and §3.3.14,
			// <https://www.rfc-editor.org/rfc/rfc1035.txt>, read
			// 2026-10-12), so nothing is quoted or escaped: a caller's
			// quotes are presentation and are dropped, and a long value
			// (RSA-2048 DKIM p= runs ~410 bytes) is cut into several
			// strings. hickory refuses a single string past 255 bytes.
			// RFC 2136 §2.5.4 deletes an RR only when its RDATA matches
			// byte for byte, chunk boundaries included
			// (<https://www.rfc-editor.org/rfc/rfc2136.txt>, read
			// 2026-10-12), so the cut must be the same on every call:
			// it is always `txt_character_strings` of the logical value.
			let strings = txt_character_strings(value)
				.into_iter()
				.map(String::into_bytes);
			let txt = TXT::try_new(strings)
				.map_err(|e| ProviderError::Remote(format!("bad TXT value: {e}")))?;
			Ok(RData::TXT(txt))
		}
		RecordKind::Tlsa => Ok(RData::TLSA(tlsa(value)?)),
		// The SMIMEA wire format is the TLSA one (RFC 8162 section 2).
		RecordKind::Other(token) if token == "SMIMEA" => Ok(RData::SMIMEA(SMIMEA(tlsa(value)?))),
		RecordKind::Srv => {
			let (priority, weight, port, target) = parse_srv(value)
				.ok_or_else(|| ProviderError::Remote(format!("bad SRV value: {value}")))?;
			let target_name = Name::from_ascii(&target)
				.map_err(|e| ProviderError::Remote(format!("bad SRV target: {e}")))?;
			Ok(RData::SRV(SRV::new(priority, weight, port, target_name)))
		}
		RecordKind::Caa => {
			// CAA in presentation form: `<flags> <tag> <value>`. hickory's
			// CAA struct is `#[non_exhaustive]` and only constructs for
			// `issue` / `issuewild` / `iodef` tags, so for an `issue` record
			// we pass the CA name through `new_issue`. The wire bytes match
			// RFC 8659 because hickory emits `<flags> <taglen> <tag> <value>`
			// on its own. We do not support `issuewild` / `iodef` here
			// because the build_records path only emits `issue`.
			let mut parts = value.splitn(3, ' ');
			let flags: u8 = parts
				.next()
				.and_then(|p| p.parse().ok())
				.ok_or_else(|| ProviderError::Remote("CAA needs flags tag value".into()))?;
			let tag = parts
				.next()
				.ok_or_else(|| ProviderError::Remote("CAA needs flags tag value".into()))?
				.to_string();
			let ca_value = parts
				.next()
				.ok_or_else(|| ProviderError::Remote("CAA needs flags tag value".into()))?
				.trim_matches('"');
			let issuer_critical = flags & 0x80 != 0;
			if tag != "issue" {
				return Err(ProviderError::Remote(format!(
					"rfc2136 only emits CAA issue tags, got {tag}"
				)));
			}
			let name = Name::from_ascii(ca_value)
				.map_err(|e| ProviderError::Remote(format!("bad CAA issuer: {e}")))?;
			// `CAA::new_issue` encodes the value bytes itself; we have to
			// zero out the issuer-critical bit from `reserved_flags` because
			// hickory derives it from the dedicated `issuer_critical` field.
			Ok(RData::CAA(CAA::new_issue(
				issuer_critical,
				Some(name),
				Vec::new(),
			)))
		}
		RecordKind::Mx => {
			// MX in presentation form: `<priority> <target>`. RFC 1035 wire
			// form: `<preference:16> <exchange:Name>`.
			let mut parts = value.split_whitespace();
			let preference: u16 = parts
				.next()
				.and_then(|p| p.parse().ok())
				.ok_or_else(|| ProviderError::Remote("MX needs priority target".into()))?;
			let exchange = Name::from_ascii(
				parts
					.next()
					.ok_or_else(|| ProviderError::Remote("MX needs priority target".into()))?
					.trim_end_matches('.'),
			)
			.map_err(|e| ProviderError::Remote(format!("bad MX exchange: {e}")))?;
			Ok(RData::MX(MX::new(preference, exchange)))
		}
		RecordKind::Ns | RecordKind::Https | RecordKind::Svcb | RecordKind::Other(_) => {
			Err(ProviderError::Unsupported)
		}
	}
}

/// A TLSA value in presentation form, "usage selector matching cert-hex".
fn tlsa(value: &str) -> Result<TLSA, ProviderError> {
	let mut parts = value.split_whitespace();
	let usage = parts
		.next()
		.and_then(|p| p.parse::<u8>().ok())
		.ok_or_else(|| ProviderError::Remote("TLSA needs usage selector matching cert".into()))?;
	let selector = parts
		.next()
		.and_then(|p| p.parse::<u8>().ok())
		.ok_or_else(|| ProviderError::Remote("TLSA needs usage selector matching cert".into()))?;
	let matching = parts
		.next()
		.and_then(|p| p.parse::<u8>().ok())
		.ok_or_else(|| ProviderError::Remote("TLSA needs usage selector matching cert".into()))?;
	let cert_hex = parts
		.next()
		.ok_or_else(|| ProviderError::Remote("TLSA needs usage selector matching cert".into()))?;
	let cert = hex_decode(cert_hex)
		.map_err(|e| ProviderError::Remote(format!("TLSA cert is not hex: {e}")))?;
	Ok(TLSA::new(
		CertUsage::from(usage),
		Selector::from(selector),
		Matching::from(matching),
		cert,
	))
}

/// Hex string → bytes, both upper- and lower-case.
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
	if !s.len().is_multiple_of(2) {
		return Err("odd length".into());
	}
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
		.collect()
}

/// Random 16-bit message id. The TSIG signature covers the bytes that
/// include the id, so picking it non-deterministically keeps replays
/// non-viable on top of the MAC.
fn rand_id() -> u16 {
	rand::random()
}

mod message;

#[cfg(test)]
mod tests;
