//! Outbound webhook configuration: deliver event notifications to an HTTP
//! endpoint, optionally signed with an HMAC-SHA256 secret.

use serde::Deserialize;
use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};

/// Where and how to POST event notifications. Present enables webhooks.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
	/// The HTTPS endpoint that receives event payloads.
	pub url: String,
	/// Optional shared secret; when set, each request carries an
	/// `X-Webhook-Signature: sha256=<hex>` HMAC of the body.
	#[serde(default)]
	pub secret: Option<String>,
	/// With `false` the section stays in the file but no event is posted.
	/// `epistle webhook disable|enable` flips it.
	#[serde(default = "default_enabled")]
	pub enabled: bool,
	/// Whether the endpoint may be a private destination: a loopback
	/// address, a private network of the site, or the link-local address
	/// where the cloud metadata lives. Off by default: the webhook client
	/// refuses those destinations, and a webhook that names one without
	/// this option would never deliver anything.
	#[serde(default)]
	pub allow_private_webhooks: bool,
}

/// The webhooks of one tenant: `[tenant.webhook]` declares one, and
/// `[[tenant.webhook]]` several. Each receives every event of the tenant.
#[derive(Debug, Clone)]
pub struct TenantWebhooks(pub Vec<Webhook>);

impl<'de> Deserialize<'de> for TenantWebhooks {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		struct OneOrMany;
		impl<'de> Visitor<'de> for OneOrMany {
			type Value = TenantWebhooks;

			fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
				f.write_str("a webhook table, or an array of them")
			}

			fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
				Webhook::deserialize(MapAccessDeserializer::new(map))
					.map(|webhook| TenantWebhooks(vec![webhook]))
			}

			fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
				let webhooks: Vec<Webhook> = Vec::deserialize(SeqAccessDeserializer::new(seq))?;
				if webhooks.is_empty() {
					return Err(<A::Error as serde::de::Error>::invalid_length(0, &self));
				}
				Ok(TenantWebhooks(webhooks))
			}
		}
		deserializer.deserialize_any(OneOrMany)
	}
}

mod validate;

const fn default_enabled() -> bool {
	true
}

impl std::fmt::Debug for Webhook {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Webhook")
			.field("url", &super::debug::shown_url(&self.url))
			.field("secret", &self.secret.as_ref().map(|_| "***"))
			.field("enabled", &self.enabled)
			.field("allow_private_webhooks", &self.allow_private_webhooks)
			.finish()
	}
}

#[cfg(test)]
mod tests;
