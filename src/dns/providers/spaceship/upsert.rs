//! The Spaceship upsert and delete.

use super::*;

impl SpaceshipProvider {
	pub(super) async fn upsert_inner(&self, record: DnsRecord) -> Result<(), ProviderError> {
		self.authorize(&record)?;
		let kind = Self::api_kind(&record.kind)?;
		let rel = self.relative_name(&record.name);
		// A TXT is added before the old value of its purpose is removed, so
		// a refused add leaves the old record in place. The old value is read
		// from the zone and removed by its stored text: a TXT delete matches
		// the exact value, and removing by the new value would leave a
		// rotated DKIM key behind. A sibling of another purpose is never
		// named. A value the zone already holds is never sent again, so a
		// republish adds nothing and the upsert does not depend on Spaceship
		// answering a second identical item. When a removal fails after the
		// add, the zone holds both values until the next upsert of the same
		// purpose: that run finds the new value held and removes only the old.
		if record.kind == RecordKind::Txt {
			let values = self.txt_values_at(&rel).await?;
			let held: Vec<String> = values
				.iter()
				.filter(|old| crate::dns::txt::same_txt_value(old, &record.value))
				.cloned()
				.collect();
			let stale: Vec<String> = values
				.into_iter()
				.filter(|old| {
					same_txt_purpose(old, &record.value)
						&& !crate::dns::txt::same_txt_value(old, &record.value)
				})
				.collect();
			// A held value is left as it is. A delete names a value and drops
			// every copy of it, so no copy can be removed without removing the
			// one that stays; identical copies are kept rather than deleted
			// before an add that the zone may refuse.
			if held.is_empty() {
				self.add(kind, &rel, &record).await?;
			}
			for old in stale {
				self.remove_value(kind, &rel, Some(old)).await?;
			}
			return Ok(());
		}
		// Spaceship has no in-place update: remove the existing matching
		// record first, then add the new one. remove() is a 204 either way,
		// so this is also the idempotent path when the record is absent.
		self.remove(kind, &rel, &record).await?;
		self.add(kind, &rel, &record).await
	}

	/// The stored values of every TXT at the relative name `rel`, as the
	/// list returns them.
	pub(super) async fn txt_values_at(&self, rel: &str) -> Result<Vec<String>, ProviderError> {
		Ok(self
			.list_all()
			.await?
			.into_iter()
			.filter(|item| {
				item.get("type").and_then(|v| v.as_str()) == Some("TXT")
					&& item.get("name").and_then(|v| v.as_str()) == Some(rel)
			})
			.filter_map(|item| {
				item.get("value")
					.and_then(|v| v.as_str())
					.map(str::to_string)
			})
			.collect())
	}

	pub(super) async fn delete_inner(&self, record: DnsRecord) -> Result<(), ProviderError> {
		self.authorize(&record)?;
		let kind = Self::api_kind(&record.kind)?;
		let rel = self.relative_name(&record.name);
		self.remove(kind, &rel, &record).await
	}
}
