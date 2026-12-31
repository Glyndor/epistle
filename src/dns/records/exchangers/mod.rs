//! The MX and SPF records of the domains that have an inbound gateway in
//! front.

use crate::config::Config;
use crate::dns::lockdown::NULL_MX;
use crate::dns::provider::RecordKind;
use crate::dns::skip::DomainRole;

use super::PublishRecord;

/// Put the exchangers `mx_expected` lists in the place of the MX record that
/// names the server, and name the server in the SPF record: its `mx` term no
/// longer reaches it. The null MX and null SPF stay.
pub(crate) fn apply_expected_mx(records: &mut Vec<PublishRecord>, config: &Config) {
	if config.mx_expected.is_empty() {
		return;
	}
	*records = std::mem::take(records)
		.into_iter()
		.flat_map(|published| exchangers_of(published, config))
		.collect();
}

/// The records that stand for `published`: itself, unless it is the MX or the
/// SPF of a domain with expected exchangers.
fn exchangers_of(published: PublishRecord, config: &Config) -> Vec<PublishRecord> {
	let record = &published.record;
	if record.kind == RecordKind::Txt
		&& record.value == DomainRole::Full.spf()
		&& !config.mx_expected_for(&record.name).is_empty()
	{
		let mut entry = published;
		// The server first: it passes before the exchangers are looked up.
		entry.record.value = format!("v=spf1 a:{} mx -all", config.hostname.trim_end_matches('.'));
		return vec![entry];
	}
	if record.kind != RecordKind::Mx || record.value == NULL_MX {
		return vec![published];
	}
	let hosts = config.mx_expected_for(&record.name);
	if hosts.is_empty() {
		return vec![published];
	}
	hosts
		.iter()
		.map(|host| {
			let mut entry = published.clone();
			entry.record.value = format!("10 {}", host.trim_end_matches('.'));
			entry
		})
		.collect()
}

#[cfg(test)]
mod tests;
