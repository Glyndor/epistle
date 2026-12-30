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
