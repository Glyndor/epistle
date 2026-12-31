//! Refreshing the epistle label of Porkbun records: an edit of each record
//! epistle owns whose note is not the running version. The edit sends what the
//! writer sends for the record as read just before it.

use super::*;
use crate::dns::provider::{RECORD_CHANGED, is_own_label, record_description};
use crate::dns::rrset::same_record;

impl PorkbunProvider {
	/// A record is epistle's when it is in `owned` or its note is an epistle
	/// label. Porkbun has no tag, so those two tests are the whole test. A
	/// listing without `notes` is left alone, and so is a record the writer
	/// cannot send as it is, which is logged by name and type.
	pub(super) async fn relabel_inner(
		&self,
		zone: &str,
		owned: &[DnsRecord],
	) -> Result<usize, ProviderError> {
		crate::dns::providers::own_zone(self.secret.zone(), zone)?;
		let label = record_description();
		let mut written = 0;
		let mut changed = false;
		for listed in self.retrieve().await? {
			if !due(&listed, owned, &label) {
				continue;
			}
			// The edit replaces the whole record, so it is read again here
			// and left alone if anything but the note has changed.
			let Some(fresh) = self.read_again(&listed.id).await? else {
				continue;
			};
			if !due(&fresh, owned, &label) {
				continue;
			}
			if !same_but_note(&listed, &fresh) {
				changed = true;
				continue;
			}
			let Some(body) = self.relabel_body(&fresh, &label) else {
				tracing::warn!(
					name = %fresh.name,
					kind = %fresh.kind,
					"record label left as it is: the record cannot be sent back unchanged"
				);
				continue;
			};
			let segments = ["dns", "edit", self.secret.zone(), listed.id.as_str()];
			self.call(&segments, body.clone()).await?;
			written += 1;
			let after = self.read_again(&listed.id).await?;
			// The edit answered and the note is the old one: the zone stays
			// due, without a line at each try.
			if after
				.as_ref()
				.is_some_and(|after| after.notes == fresh.notes)
			{
				changed = true;
				continue;
			}
			if !after.is_some_and(|after| {
				after.notes.as_deref() == Some(label.as_str())
					&& self.relabel_body(&after, &label).as_ref() == Some(&body)
			}) {
				tracing::warn!(
					name = %fresh.name,
					kind = %fresh.kind,
					"record differs from what its label refresh sent; it is left as it is"
				);
			}
		}
		if changed {
			return Err(ProviderError::Remote(RECORD_CHANGED.to_string()));
		}
		Ok(written)
	}

	/// The record `id` as the zone holds it now.
	async fn read_again(&self, id: &str) -> Result<Option<Record>, ProviderError> {
		Ok(self.retrieve().await?.into_iter().find(|r| r.id == id))
	}

	/// The edit body of `listed` with `label` as its note: the body the writer
	/// sends for the record read from the listing, so a value keeps the shape
	/// epistle publishes. `None` for a type the writer does not know, or when
	/// that body would not hold all the record says.
	pub(super) fn relabel_body(&self, listed: &Record, label: &str) -> Option<serde_json::Value> {
		let record = record_of(listed)?;
		let kind = Self::api_kind(&record.kind).ok()?;
		if listed.id.is_empty() || record.value.is_empty() {
			return None;
		}
		let mut body = self.record_fields(&record, kind).ok()?;
		if !self.keeps(listed, &body) {
			return None;
		}
		body["notes"] = label.into();
		Some(body)
	}

	/// Whether the record an edit with `body` leaves says what `listed` says:
	/// type, name, TTL, priority, flags and value, both read the same way.
	/// The writer reshapes what it is given, so anything it would not give
	/// back is not sent.
	fn keeps(&self, listed: &Record, body: &serde_json::Value) -> bool {
		let text = |key: &str| body[key].as_str().unwrap_or_default();
		let name = listed.name.trim_end_matches('.');
		let zone = self.secret.zone().trim_end_matches('.');
		let rebuilt = match text("name") {
			"" => zone.to_string(),
			label => format!("{label}.{zone}"),
		};
		let prio = match listed.prio.as_str() {
			"" => Some(0),
			prio => prio.parse::<u64>().ok(),
		};
		// The edit has no field for CAA flags, so it leaves them 0.
		let content = match text("caa_tag") {
			"" => text("content").to_string(),
			tag => format!("0 {tag} {}", text("content")),
		};
		let before = reading(&listed.kind, &listed.content, &listed.prio);
		listed.kind.eq_ignore_ascii_case(text("type"))
			&& name.eq_ignore_ascii_case(&rebuilt)
			&& listed.ttl.parse::<u64>().ok() == body["ttl"].as_u64()
			&& prio == Some(body["prio"].as_u64().unwrap_or(0))
			&& before.is_some()
			&& before == reading(&listed.kind, &content, &listed.prio)
	}
}

/// What the content of a record of `kind` says, in one spelling; `None` when
/// it cannot be told.
fn reading(kind: &str, content: &str, prio: &str) -> Option<String> {
	match RecordKind::from_token(kind) {
		// Quoted strings are one value; unquoted text is itself, its
		// spaces included.
		RecordKind::Txt if content.starts_with('"') && content.ends_with('"') => {
			let value = txt_decode(content, TXT_FORM);
			(!value.contains('\u{fffd}')).then_some(value)
		}
		RecordKind::Mx => Some(content.strip_suffix('.').unwrap_or(content).to_string()),
		// The panel keeps the priority out of the content; the writer strips
		// the target's final dot.
		RecordKind::Srv => {
			let full = match content.split(' ').count() {
				3 => format!("{prio} {content}"),
				_ => content.to_string(),
			};
			Some(full.strip_suffix('.').unwrap_or(&full).to_string())
		}
		// A run of spaces does not say where the tag or value begins.
		RecordKind::Caa => {
			let mut parts = content.splitn(3, ' ');
			let (flags, tag, rest) = (parts.next()?, parts.next()?, parts.next()?);
			let value = rest
				.strip_prefix('"')
				.and_then(|v| v.strip_suffix('"'))
				.unwrap_or(rest);
			(flags == "0" && !tag.is_empty() && !value.is_empty() && !content.contains("  "))
				.then(|| format!("{tag} {value}"))
		}
		_ => Some(content.to_string()),
	}
}

/// Whether `record` is epistle's and its note is not the running label.
fn due(record: &Record, owned: &[DnsRecord], label: &str) -> bool {
	let Some(note) = record.notes.as_deref() else {
		return false;
	};
	let ours = is_own_label(note)
		|| record_of(record).is_some_and(|r| owned.iter().any(|o| same_record(o, &r)));
	ours && note != label
}

/// Whether the values an edit sends are the same in both readings.
fn same_but_note(a: &Record, b: &Record) -> bool {
	(&a.name, &a.kind, &a.content, &a.ttl, &a.prio)
		== (&b.name, &b.kind, &b.content, &b.ttl, &b.prio)
}
