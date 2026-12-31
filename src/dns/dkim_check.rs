//! The check of the DKIM key a domain publishes at a selector.

use crate::dns::provider::txt_purpose;
use crate::dns::txt::txt_logical;
use crate::spf::DnsLookup;
use crate::spf::failure::observed;

use super::{Check, Status, single_record};

/// The value of the tag `name` of a DKIM record.
/// Tag names are case-sensitive (RFC 6376 section 3.2): `P=` is not `p=`.
pub(super) fn tag(record: &str, name: &str) -> Option<String> {
	txt_logical(record).split(';').find_map(|tag| {
		let (key, value) = tag.split_once('=')?;
		(key.trim() == name).then(|| value.trim().to_string())
	})
}

/// Whether a TXT value is a DKIM key record: one tagged `v=DKIM1`, or one with
/// no `v=` tag, which is optional (RFC 6376 section 3.6.1), and a `p=` tag.
pub(crate) fn is_key_record(record: &str) -> bool {
	txt_purpose(record) == Some("v=DKIM1")
		|| (tag(record, "v").is_none() && tag(record, "p").is_some())
}

/// Why a key record holds no key a verifier can use: it has no `p=` tag, or an
/// empty one, which says the key is revoked (RFC 6376 section 3.6.1).
pub(crate) fn key_fault(record: &str) -> Option<&'static str> {
	match tag(record, "p") {
		None => Some("the published record has no p="),
		Some(p) if p.is_empty() => Some("the published key is revoked (empty p=)"),
		Some(_) => None,
	}
}

/// What is wrong with the key type `published` declares, `expected` being the
/// record of the signing key. A record without `k=` is an rsa one (RFC 6376
/// section 3.6.1) and the value is case-sensitive (section 3.2).
pub(crate) fn key_type_fault(published: &str, expected: &str) -> Option<String> {
	let wanted = tag(expected, "k").unwrap_or_else(|| "rsa".to_string());
	match tag(published, "k") {
		Some(found) if found == wanted => None,
		None if wanted == "rsa" => None,
		None => Some(format!(
			"the record has no k={wanted}; receivers read it as an rsa key"
		)),
		Some(_) => Some(format!(
			"the k= of the record is not {wanted}; write k={wanted}"
		)),
	}
}

/// One key record at the name, with a key in it.
pub(super) async fn check(domain: &str, selector: &str, dns: &dyn DnsLookup) -> Check {
	let kind = format!("DKIM {selector}");
	let name = format!("{selector}._domainkey.{domain}");
	let (answer, failure) = observed(dns.txt(&name)).await;
	let Ok(records) = answer else {
		return Check::failed(kind, name, failure);
	};
	let keys: Vec<&String> = records.iter().filter(|r| is_key_record(r)).collect();
	let check = single_record(&kind, &name, "v=DKIM1", &keys);
	let fault = keys.first().and_then(|key| key_fault(key));
	match fault {
		Some(fault) if check.status == Status::Ok => Check::missing(kind, name, fault),
		_ => check,
	}
}
