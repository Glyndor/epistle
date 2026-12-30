//! The identity a message's reputation is kept under: the one the server
//! verified for it, and no other. A domain nobody verified is never judged or
//! counted, so nobody can spend the reputation of a domain they do not control.

use crate::dkim::{DkimOutcome, DkimResult};
use crate::dmarc::organizational_domain;

/// The verified domain of a message from `envelope` (its envelope domain).
///
/// It is the envelope domain when SPF passed for it (`spf_passed`). Otherwise
/// it is the `d=` domain of a DKIM signature that passed and is aligned with
/// the envelope domain (the same organizational domain). Otherwise nothing is
/// verified and `None` is returned.
pub fn verified_domain(
	spf_passed: bool,
	envelope: Option<&str>,
	dkim: &[DkimResult],
) -> Option<String> {
	let envelope = envelope?.to_ascii_lowercase();
	if spf_passed {
		return Some(envelope);
	}
	let owner = organizational_domain(&envelope);
	dkim.iter().find_map(|result| {
		let domain = result.domain.as_deref()?.to_ascii_lowercase();
		(result.outcome == DkimOutcome::Pass && organizational_domain(&domain) == owner)
			.then_some(domain)
	})
}

/// The identity verified on arrival, read back from a stored message: the
/// `Authentication-Results` field the server wrote under its own host name.
///
/// Only the field whose authserv-id is `hostname` counts. A field from
/// outside claiming that host name is stripped on arrival (see
/// `smtp::inbound_headers`), so the first one that names it is the server's.
/// Its `spf=pass smtp.mailfrom=` and `dkim=pass header.d=` entries are read
/// back and judged by [`verified_domain`], as they were on arrival. A message
/// with no such field verifies nothing.
pub fn verified_on_arrival(raw: &[u8], hostname: &str) -> Option<String> {
	let field = own_results(raw, hostname)?;
	let mut spf_passed = false;
	let mut envelope: Option<String> = None;
	let mut dkim = Vec::new();
	for method in field.split(';').skip(1) {
		let mut tokens = method.split_whitespace();
		let Some(head) = tokens.next() else { continue };
		let Some((name, result)) = head.split_once('=') else {
			continue;
		};
		let pairs: Vec<(&str, &str)> = tokens.filter_map(|t| t.split_once('=')).collect();
		if name.eq_ignore_ascii_case("spf") {
			if let Some((_, domain)) = pairs
				.iter()
				.find(|(key, _)| key.eq_ignore_ascii_case("smtp.mailfrom"))
			{
				envelope = Some(domain.to_ascii_lowercase());
				spf_passed = result.eq_ignore_ascii_case("pass");
			}
		} else if name.eq_ignore_ascii_case("dkim") && result.eq_ignore_ascii_case("pass") {
			let domain = pairs
				.iter()
				.find(|(key, _)| key.eq_ignore_ascii_case("header.d"))
				.map(|(_, domain)| (*domain).to_owned());
			dkim.push(DkimResult {
				outcome: DkimOutcome::Pass,
				domain,
			});
		}
	}
	verified_domain(spf_passed, envelope.as_deref(), &dkim)
}

/// The text of the first `Authentication-Results` field of the header block
/// whose authserv-id is `hostname`, unfolded. `None` when there is none.
fn own_results(raw: &[u8], hostname: &str) -> Option<String> {
	let text = String::from_utf8_lossy(raw);
	let mut fields: Vec<String> = Vec::new();
	for line in text.split('\n') {
		let line = line.trim_end_matches('\r');
		if line.is_empty() {
			break;
		}
		if line.starts_with(' ') || line.starts_with('\t') {
			if let Some(last) = fields.last_mut() {
				last.push(' ');
				last.push_str(line.trim());
			}
			continue;
		}
		let Some((name, value)) = line.split_once(':') else {
			continue;
		};
		if name.trim().eq_ignore_ascii_case("Authentication-Results") {
			fields.push(value.trim().to_owned());
		}
	}
	fields.into_iter().find(|field| {
		let id = field
			.split(';')
			.next()
			.unwrap_or("")
			.trim()
			.trim_end_matches('.');
		id.eq_ignore_ascii_case(hostname.trim_end_matches('.'))
	})
}
