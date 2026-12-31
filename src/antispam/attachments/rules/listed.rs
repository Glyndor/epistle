//! What an allow list of extensions admits, and the parts no allow list
//! judges.

use super::{extensions_of, name_variants};

/// The types a signature of a `multipart/signed` message is declared as.
const SIGNATURE_TYPES: [&str; 3] = [
	"application/pkcs7-signature",
	"application/x-pkcs7-signature",
	"application/pgp-signature",
];

/// The types of the machine-readable parts of a `multipart/report`: delivery
/// and disposition notifications, feedback reports and returned headers.
const REPORT_TYPES: [&str; 6] = [
	"message/delivery-status",
	"message/global-delivery-status",
	"message/disposition-notification",
	"message/global-disposition-notification",
	"message/feedback-report",
	"message/global-headers",
];

/// Whether every reading of `name` ends in an extension `listed` admits
/// (given in lower case, without the dot).
pub(in crate::antispam::attachments) fn name_ends_in(
	name: &str,
	listed: impl Fn(&str) -> bool,
) -> bool {
	name_variants(name).iter().all(|variant| {
		extensions_of(variant)
			.0
			.is_some_and(|ext| listed(ext.as_str()))
	})
}

/// Whether a part directly inside a `container` multipart is one the mail
/// protocols put there: the signature of a signed message or the
/// machine-readable part of a report, declared as nothing else and named, if
/// at all, as such a part is. No allow list judges it: a list chooses which
/// files may travel, not whether a bounce or a signature does.
pub(in crate::antispam::attachments) fn is_protocol_part(
	container: &str,
	declared: &[String],
	names: &[String],
) -> bool {
	let (types, extensions): (&[&str], &[&str]) = match container {
		"multipart/signed" => (&SIGNATURE_TYPES, &["p7s", "asc", "sig"]),
		"multipart/report" => (&REPORT_TYPES, &["txt"]),
		_ => return false,
	};
	!declared.is_empty()
		&& declared.iter().all(|kind| types.contains(&kind.as_str()))
		&& names
			.iter()
			.all(|name| name_ends_in(name, |ext| extensions.contains(&ext)))
}
