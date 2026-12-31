//! Refreshing the epistle label of Cloudflare records: a PATCH that carries
//! only `comment`, sent to each record epistle owns whose label is not the
//! running version.

use super::list::record_of;
use super::*;
use crate::dns::provider::{RECORD_CHANGED, is_own_label, record_description};
use crate::dns::rrset::same_record;

/// The answer to the read of one record by its id.
#[derive(Deserialize)]
struct OneRecord {
	result: RecordRef,
}

impl CloudflareProvider {
	/// A record is epistle's when it is in `owned`, or carries an epistle
	/// label, or carries this server's tag. Only the comment of such a record
	/// is written, and only when it differs from the running label.
	///
	/// Cloudflare has no conditional write. Each record is read again right
	/// before its comment is changed. If in that instant another client turns
	/// the record into one that is not epistle's and sets its own comment,
	/// that comment is replaced; the record's value is never touched. This is
	/// accepted: a comment of epistle is kept current without asking.
	pub(super) async fn relabel_inner(
		&self,
		zone: &str,
		owned: &[DnsRecord],
	) -> Result<usize, ProviderError> {
		if !self.secret.authorizes(zone) {
			return Err(ProviderError::Auth);
		}
		let zone_id = self.zone_id(zone).await?;
		let label = record_description();
		let mut written = 0;
		let mut changed = false;
		for listed in self.list_refs(&zone_id, zone).await? {
			if !self.is_ours(&listed, owned) || listed.comment.as_deref() == Some(label.as_str()) {
				continue;
			}
			let url = self.records_url(&zone_id, Some(&listed.id))?;
			let current = self.get_json::<OneRecord>(url).await?.result;
			if !self.is_ours(&current, owned) || current.comment.as_deref() == Some(label.as_str())
			{
				continue;
			}
			if current.kind != listed.kind
				|| current.name != listed.name
				|| current.content != listed.content
			{
				changed = true;
				continue;
			}
			self.patch_comment(&zone_id, &listed.id, &label).await?;
			written += 1;
		}
		if changed {
			return Err(ProviderError::Remote(RECORD_CHANGED.to_string()));
		}
		Ok(written)
	}

	/// Whether any of the three ownership conditions holds for `found`.
	fn is_ours(&self, found: &RecordRef, owned: &[DnsRecord]) -> bool {
		let record = record_of(found);
		owned.iter().any(|o| same_record(o, &record))
			|| found.comment.as_deref().is_some_and(is_own_label)
			|| self
				.host_tag
				.as_deref()
				.is_some_and(|tag| found.tags.iter().any(|t| t == tag))
	}

	/// PATCH the comment of the record `id`; no other field is sent.
	async fn patch_comment(
		&self,
		zone_id: &str,
		id: &str,
		comment: &str,
	) -> Result<(), ProviderError> {
		let url = self.records_url(zone_id, Some(id))?;
		let body = serde_json::json!({ "comment": comment });
		let response = self
			.client
			.patch(url.into_url())
			.bearer_auth(self.secret.token())
			.header(reqwest::header::CONTENT_TYPE, "application/json")
			.body(body.to_string())
			.send()
			.await
			.map_err(transport)?;
		decode_ok(response).await
	}
}
