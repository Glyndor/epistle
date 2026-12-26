//! A Google Cloud DNS provider implementing [`DnsProvider`].
//!
//! Authentication runs as a Google service account: a JWT (RS256) minted from
//! the service-account private key is exchanged at
//! `https://oauth2.googleapis.com/token` for a short-lived OAuth access token
//! (scope `ndev.clouddns.readwrite`), cached in-process until one minute before
//! it expires. The cached token is then used as `Authorization: Bearer …` on
//! every request to `https://dns.googleapis.com/dns/v1`.
//!
//! The Google API is zone-keyed: every record lives in a `managedZone` whose
//! `dnsName` ends in a dot (`example.org.`). Each epistle change lists the
//! zone's rrsets and submits one change request carrying `additions` (and,
//! when replacing, `deletions`). Deleting an absent rrset is a no-op (`Ok`).
//!
//! Endpoints (Cloud DNS REST API v1):
//!   - List managed zones:
//!     <https://cloud.google.com/dns/docs/reference/v1/managedZones/list>
//!   - List rrsets:
//!     <https://cloud.google.com/dns/docs/reference/v1/resourceRecordSets/list>
//!   - Create a change:
//!     <https://cloud.google.com/dns/docs/reference/v1/changes/create>
//!
//! OAuth: <https://developers.google.com/identity/protocols/oauth2/service-account>.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64STD;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::rand::SystemRandom;
use ring::signature::{self, RsaKeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::net::HttpsUrl;

use crate::dns::provider::{
	DnsProvider, DnsRecord, ProviderError, RecordKind, ScopedSecret, ZoneOp, same_txt_purpose,
};
use crate::dns::providers::transport;
use crate::dns::publish::provider::{Change, ReceiptOp, SnapshotOp};
use crate::dns::txt::{TxtForm, same_txt_value, txt_decode, txt_encode};

mod list;

/// How Cloud DNS wants a TXT value written and lists it back; see
/// `GcloudProvider::rrdatas`.
const TXT_FORM: TxtForm = TxtForm::Presentation;

const TOKEN_AUDIENCE: &str = "https://oauth2.googleapis.com/token";
const DNS_SCOPE: &str = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";
const JWT_TTL_SECS: u64 = 3600;
const TOKEN_LEEWAY_SECS: u64 = 60;
const DEFAULT_TOKEN_BASE: &str = "https://oauth2.googleapis.com";
const DEFAULT_DNS_BASE: &str = "https://dns.googleapis.com/dns/v1";

type Op<'a> = Pin<Box<dyn Future<Output = Result<(), ProviderError>> + Send + 'a>>;
type ListOp<'a> = Pin<Box<dyn Future<Output = Result<Vec<DnsRecord>, ProviderError>> + Send + 'a>>;

/// Parsed Google service-account JSON. The other fields (`type`,
/// `private_key_id`, `universe_domain`, …) are ignored so an unchanged
/// upstream JSON keeps working.
#[derive(Clone, Deserialize)]
pub struct ServiceAccount {
	/// Service-account email (`<id>@<project>.iam.gserviceaccount.com`).
	#[serde(rename = "client_email")]
	pub client_email: String,
	/// PKCS#8 PEM private key used to sign the JWT.
	#[serde(rename = "private_key")]
	pub private_key: String,
	/// GCP project id that owns the zone.
	#[serde(rename = "project_id")]
	pub project_id: String,
}

#[derive(Clone)]
struct CachedToken {
	access_token: String,
	expires_at: Instant,
}

#[derive(Deserialize)]
#[allow(non_snake_case)]
struct ListZonesResp {
	#[serde(default)]
	managedZones: Vec<ZoneRef>,
}

#[derive(Deserialize)]
#[allow(non_snake_case)]
struct ZoneRef {
	name: String,
	dnsName: String,
	/// `public` or `private`; a zone that does not say is public.
	visibility: Option<String>,
}

#[derive(Deserialize, Clone, Serialize)]
pub(crate) struct Rrset {
	name: String,
	#[serde(rename = "type")]
	kind: String,
	#[serde(default)]
	ttl: u32,
	#[serde(default)]
	rrdatas: Vec<String>,
}

#[derive(Deserialize)]
struct ListRrsetsResp {
	#[serde(default)]
	rrsets: Vec<Rrset>,
	/// Set when more rrsets follow on another page.
	#[serde(default, rename = "nextPageToken")]
	next_page_token: Option<String>,
}

/// A Google Cloud DNS-backed DNS provider for one managed zone.
pub struct GcloudProvider {
	client: reqwest::Client,
	account: ServiceAccount,
	zone: String,
	cached: Arc<Mutex<Option<CachedToken>>>,
	token_base: HttpsUrl,
	dns_base: HttpsUrl,
}

impl GcloudProvider {
	/// Build a provider for `secret.zone()` using the parsed service account.
	/// `secret.token()` is unused: Google authenticates by signature, not
	/// bearer, so the [`ScopedSecret`] is only a zone handle here.
	pub fn new(secret: ScopedSecret, account: ServiceAccount) -> Self {
		GcloudProvider {
			client: crate::dns::providers::http_client(),
			account,
			zone: secret.zone().to_string(),
			cached: Arc::new(Mutex::new(None)),
			token_base: HttpsUrl::from_static(DEFAULT_TOKEN_BASE),
			dns_base: HttpsUrl::from_static(DEFAULT_DNS_BASE),
		}
	}

	/// Point the OAuth2 token endpoint at an alternate URL (tests).
	pub fn with_token_base(mut self, base: HttpsUrl) -> Self {
		self.token_base = base;
		self
	}

	/// Point the Cloud DNS API at an alternate URL (tests).
	/// The base is the API root including its version (`.../dns/v1`).
	pub fn with_dns_base(mut self, base: HttpsUrl) -> Self {
		self.dns_base = base;
		self
	}

	/// The Google API type token for a kind we can publish; MX/SRV need
	/// priority/weight handling we do not emit yet.
	fn api_kind(kind: &RecordKind) -> Result<&'static str, ProviderError> {
		match kind {
			RecordKind::A => Ok("A"),
			RecordKind::Aaaa => Ok("AAAA"),
			RecordKind::Txt => Ok("TXT"),
			RecordKind::Cname => Ok("CNAME"),
			RecordKind::Mx => Ok("MX"),
			RecordKind::Srv => Ok("SRV"),
			RecordKind::Tlsa => Ok("TLSA"),
			RecordKind::Caa => Ok("CAA"),
			RecordKind::Ns | RecordKind::Https | RecordKind::Svcb | RecordKind::Other(_) => {
				Err(ProviderError::Unsupported)
			}
		}
	}

	/// Whether `record` sits inside `self.zone` (case-insensitive). Reject
	/// before any network call.
	fn authorize(&self, record: &DnsRecord) -> Result<(), ProviderError> {
		let name = record.name.trim_end_matches('.').to_ascii_lowercase();
		let zone = self.zone.trim_end_matches('.').to_ascii_lowercase();
		if name == zone || name.ends_with(&format!(".{zone}")) {
			Ok(())
		} else {
			Err(ProviderError::Auth)
		}
	}

	/// The fully-qualified, trailing-dot name Cloud DNS expects for `record`.
	/// `authorize()` must have already approved the name.
	fn fqdn(&self, record: &DnsRecord) -> String {
		let name = record.name.trim_end_matches('.').to_ascii_lowercase();
		let zone = self.zone.trim_end_matches('.').to_ascii_lowercase();
		if name == zone {
			format!("{zone}.")
		} else {
			let label = name.strip_suffix(&format!(".{zone}")).unwrap_or(&name);
			format!("{label}.{zone}.")
		}
	}

	/// Cloud DNS takes `rrdatas` in RFC 1035 presentation form and asks for
	/// a TXT to be quoted and pre-split: "If your record data is more than
	/// 255 bytes, divide your record into 255-byte strings and enclose each
	/// string in quotation marks", with `"String one" "String two"` as its
	/// example (<https://docs.cloud.google.com/dns/docs/records-overview>, TXT
	/// section, read 2026-10-12). Each `rrdatas` element is a separate
	/// record, so the strings go space-separated in ONE element; several
	/// elements would be several TXT records, which no DKIM verifier
	/// stitches back together. The read form is not documented; it is read
	/// as the same presentation form ([`TXT_FORM`]). Every other kind
	/// carries one verbatim rdata.
	fn rrdatas(&self, record: &DnsRecord) -> Vec<String> {
		if record.kind == RecordKind::Txt {
			vec![txt_encode(&record.value, TXT_FORM)]
		} else {
			vec![record.value.clone()]
		}
	}

	/// Classify a `reqwest` response: `Auth` for 401/403/404, `Remote` for
	/// anything else non-2xx, success otherwise. Body is left in `response`.
	fn classify(
		response: &reqwest::Response,
		treat_404_as_auth: bool,
	) -> Result<(), ProviderError> {
		let status = response.status();
		if status == reqwest::StatusCode::UNAUTHORIZED
			|| status == reqwest::StatusCode::FORBIDDEN
			|| (treat_404_as_auth && status == reqwest::StatusCode::NOT_FOUND)
		{
			return Err(ProviderError::Auth);
		}
		if status.is_success() {
			Ok(())
		} else {
			Err(ProviderError::Remote(format!("HTTP {status}")))
		}
	}

	/// `{dns_base}/projects/{project}/managedZones[/{tail...}]`, with the
	/// project id and every tail segment escaped as one path segment. The
	/// base already ends in `/dns/v1`, which is not repeated here.
	fn managed_zones_url(&self, tail: &[&str]) -> Result<HttpsUrl, ProviderError> {
		let mut segments = vec!["projects", self.account.project_id.as_str(), "managedZones"];
		segments.extend_from_slice(tail);
		Ok(self.dns_base.with_segments(segments)?)
	}

	/// The managed-zone id (`name`) of the public zone whose `dnsName`
	/// matches `zone`, or `None` when the project holds no public zone with
	/// that name. The lookup is an exact match, so a name below a zone
	/// (`mail.example.org`) is not a zone of its own. A private zone of the
	/// same name does not answer on the internet, and two public zones of
	/// one name are ambiguous: both are refused, not guessed.
	async fn find_managed_zone(&self, zone: &str) -> Result<Option<String>, ProviderError> {
		let token = self.ensure_token().await?;
		let dns_name = format!("{}.", zone.trim_end_matches('.'));
		let url = self
			.managed_zones_url(&[])?
			.with_query("dnsName", &dns_name);
		let response = self
			.client
			.get(url.into_url())
			.bearer_auth(&token)
			.send()
			.await
			.map_err(transport)?;
		Self::classify(&response, true)?;
		let text = self.read_body(response).await?;
		let parsed: ListZonesResp =
			serde_json::from_str(&text).map_err(|e| ProviderError::Remote(e.to_string()))?;
		let wanted = zone.trim_end_matches('.');
		let mut public = parsed.managedZones.into_iter().filter(|z| {
			z.dnsName.trim_end_matches('.') == wanted
				&& z.visibility.as_deref().unwrap_or("public") == "public"
		});
		let found = public.next();
		if public.next().is_some() {
			return Err(ProviderError::Remote(format!(
				"more than one public managed zone named {wanted}"
			)));
		}
		Ok(found.map(|z| z.name))
	}

	/// The managed-zone id (`name`) whose `dnsName` matches `zone`. A zone
	/// the project does not hold is an error here: the caller asked to
	/// write in it.
	async fn managed_zone_id(&self, zone: &str) -> Result<String, ProviderError> {
		self.find_managed_zone(zone)
			.await?
			.ok_or_else(|| ProviderError::ZoneNotFound(zone.to_string()))
	}

	async fn send_change(
		&self,
		managed_zone: &str,
		additions: &[Rrset],
		deletions: &[Rrset],
	) -> Result<reqwest::Response, ProviderError> {
		let token = self.ensure_token().await?;
		let url = self.managed_zones_url(&[managed_zone, "changes"])?;
		let body = serde_json::to_string(&json!({
			"additions": additions,
			"deletions": deletions,
		}))
		.map_err(|e| ProviderError::Remote(e.to_string()))?;
		let response = self
			.client
			.post(url.into_url())
			.bearer_auth(&token)
			.header(reqwest::header::CONTENT_TYPE, "application/json")
			.body(body)
			.send()
			.await
			.map_err(transport)?;
		Ok(response)
	}

	async fn post_change(
		&self,
		managed_zone: &str,
		additions: &[Rrset],
		deletions: &[Rrset],
	) -> Result<(), ProviderError> {
		let response = self.send_change(managed_zone, additions, deletions).await?;
		Self::classify(&response, false)
	}

	async fn read_body(&self, response: reqwest::Response) -> Result<String, ProviderError> {
		crate::dns::providers::read_body(response).await
	}

	async fn list_inner(&self, zone: &str) -> Result<Vec<DnsRecord>, ProviderError> {
		let managed_zone = self.managed_zone_id(zone).await?;
		let rrsets = self.list_rrsets(&managed_zone).await?;
		let zone_name = self.zone.trim_end_matches('.').to_ascii_lowercase();
		Ok(rrsets
			.iter()
			.filter(|r| {
				let n = r.name.trim_end_matches('.').to_ascii_lowercase();
				n == zone_name || n.ends_with(&format!(".{zone_name}"))
			})
			.flat_map(Self::records_of)
			.collect())
	}

	/// The records of one rrset, each as epistle reads it.
	fn records_of(rrset: &Rrset) -> Vec<DnsRecord> {
		let kind = RecordKind::from_token(&rrset.kind);
		let name = rrset.name.trim_end_matches('.').to_string();
		rrset
			.rrdatas
			.iter()
			.map(|value| DnsRecord {
				name: name.clone(),
				kind: kind.clone(),
				value: if kind == RecordKind::Txt {
					txt_decode(value, TXT_FORM)
				} else {
					value.clone()
				},
				ttl: rrset.ttl,
				proxied: None,
			})
			.collect()
	}
}

impl DnsProvider for GcloudProvider {
	fn upsert(&self, zone: &str, record: DnsRecord) -> Op<'_> {
		let zone = zone.to_string();
		Box::pin(crate::dns::providers::within(async move {
			self.upsert_inner(&zone, record).await
		}))
	}
	/// Strict by value: this provider's delete removes a value-bearing TXT
	/// only when `same_txt_value` matches.
	fn delete_exact(&self, zone: &str, record: DnsRecord) -> Op<'_> {
		let zone = zone.to_string();
		Box::pin(crate::dns::providers::within(async move {
			self.delete_exact_inner(&zone, record).await
		}))
	}
	fn delete(&self, zone: &str, record: DnsRecord) -> Op<'_> {
		let zone = zone.to_string();
		Box::pin(crate::dns::providers::within(async move {
			self.delete_inner(&zone, record).await
		}))
	}
	fn list(&self, zone: &str) -> ListOp<'_> {
		let zone = zone.to_string();
		let zone_name = zone.to_string();
		Box::pin(crate::dns::providers::listing(zone_name, async move {
			self.list_inner(&zone).await
		}))
	}
	fn has_zone(&self, zone: &str) -> ZoneOp<'_> {
		let zone = zone.to_string();
		Box::pin(crate::dns::providers::within(async move {
			// The managed-zone lookup answers the question on its own: it
			// reads one zone by name, not the records of a zone. An empty
			// answer is a zone that is not there; an error is a provider
			// that could not answer, and the search stops there.
			Ok(self.find_managed_zone(&zone).await?.is_some())
		}))
	}
	fn publish_snapshot<'a>(&'a self, zone: &'a str) -> SnapshotOp<'a> {
		Box::pin(self.snapshot_inner(zone))
	}
	fn apply_guarded<'a>(&'a self, zone: &'a str, change: Change) -> ReceiptOp<'a> {
		Box::pin(self.apply_inner(zone, change))
	}
}

/// Whether `old` already holds what `new` would write, so the upsert can
/// skip the change. TXT compares the logical values in any order, because
/// Cloud DNS may list a record with its strings spaced or escaped
/// differently from how it was written; every other kind compares the
/// rdata verbatim.
fn same_rdatas(record: &DnsRecord, old: &Rrset, new: &Rrset) -> bool {
	if record.kind != RecordKind::Txt {
		return old.rrdatas == new.rrdatas;
	}
	let logical = |rrdatas: &[String]| {
		let mut values: Vec<String> = rrdatas.iter().map(|r| txt_decode(r, TXT_FORM)).collect();
		values.sort();
		values
	};
	logical(&old.rrdatas) == logical(&new.rrdatas)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SignError {
	BadPem,
	BadKey,
	BadClaims,
	SigningFailed,
}

/// Sign `claims` as an RS256 JWT (header `{alg:RS256,typ:JWT}`) using the
/// PKCS#8 PEM private key from a Google service-account credential.
fn sign_rs256(private_key_pem: &str, claims: &Value) -> Result<String, SignError> {
	let pkcs8_der = pem_to_pkcs8(private_key_pem).ok_or(SignError::BadPem)?;
	let key_pair = RsaKeyPair::from_pkcs8(&pkcs8_der).map_err(|_| SignError::BadKey)?;
	let header = json!({"alg": "RS256", "typ": "JWT"});
	let header_b64 = B64URL.encode(serde_json::to_vec(&header).map_err(|_| SignError::BadClaims)?);
	let payload_b64 = B64URL.encode(serde_json::to_vec(claims).map_err(|_| SignError::BadClaims)?);
	let signing_input = format!("{header_b64}.{payload_b64}");
	let rng = SystemRandom::new();
	let mut sig = vec![0u8; key_pair.public().modulus_len()];
	key_pair
		.sign(
			&signature::RSA_PKCS1_SHA256,
			&rng,
			signing_input.as_bytes(),
			&mut sig,
		)
		.map_err(|_| SignError::SigningFailed)?;
	Ok(format!("{signing_input}.{}", B64URL.encode(sig)))
}

/// Decode a PKCS#8 PEM block (with `BEGIN PRIVATE KEY` headers) to DER bytes.
/// Tolerant to blank lines and CRLF endings.
fn pem_to_pkcs8(pem: &str) -> Option<Vec<u8>> {
	let mut in_block = false;
	let mut der = Vec::new();
	for line in pem.lines() {
		let line = line.trim();
		if line.starts_with("-----BEGIN") {
			in_block = true;
			continue;
		}
		if line.starts_with("-----END") {
			break;
		}
		if !in_block || line.is_empty() {
			continue;
		}
		let bytes = B64STD.decode(line).ok()?;
		der.extend(bytes);
	}
	(!der.is_empty()).then_some(der)
}

mod auth;
mod guarded;
mod write;

#[cfg(test)]
#[path = "test_support.rs"]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
