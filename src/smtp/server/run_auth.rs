//! Sender authentication for unauthenticated inbound mail: SPF, DKIM and
//! DMARC, the DMARC aggregate record, the `Authentication-Results` and
//! `Received-SPF` headers, and the ARC seal over them. Pulled out of the
//! connection loop in `run.rs`, which drives the session and decides what
//! to answer.

use std::net::IpAddr;

use crate::antispam::reputation::verified_domain;
use crate::smtp::reply::Reply;
use crate::smtp::session::{AcceptedMessage, Session};
use crate::smtp::trace::{format_auth_results, is_helo_identity, spf_domain};

use super::{Server, refusal_text};

impl Server {
	/// Authenticate `message` from `peer` when the session did not log in
	/// and a resolver is configured. Returns the trace headers to prepend
	/// (empty when nothing ran) and whether the sender passed SPF or DKIM
	/// (see [`sender_passed`]) and the domain verified for it, which its
	/// reputation is kept under, or the reply that refuses the message: SPF
	/// or DMARC failed, or either could not be evaluated right now. A DMARC
	/// failure whose policy asks for quarantine files the message in Junk.
	pub(super) async fn authenticate_inbound(
		&self,
		message: &mut AcceptedMessage,
		session: &Session,
		peer: Option<IpAddr>,
	) -> Result<(String, bool, Option<String>), Reply> {
		let mut auth_headers = String::new();
		let mut passed = false;
		let mut verified = None;
		// A relay the operator listed in `[smtp] trusted_networks` hands over
		// mail for other senders' domains, which its own address never
		// passes. Nothing is verified for it, so nothing is claimed.
		if self.inbound.trusts(peer) {
			return Ok((auth_headers, passed, verified));
		}
		if let (Some(dns), Some(ip), None) = (&self.spf, peer, session.authenticated()) {
			// A HELO name that is not a host name or a literal is no SPF domain
			// for a null sender, so it is not checked and names nothing.
			let helo_identity = session.helo_domain().filter(|name| is_helo_identity(name));
			let domain = spf_domain(&message.reverse_path, helo_identity);
			let outcome = match &domain {
				Some(domain) => {
					let helo = session.helo_domain().unwrap_or("");
					crate::spf::check_host(dns.as_ref(), ip, domain, &message.reverse_path, helo)
						.await
				}
				None => crate::spf::SpfOutcome::None,
			};
			match outcome {
				crate::spf::SpfOutcome::Fail => {
					self.metrics.rejected(crate::metrics::RejectReason::Spf);
					return Err(refusal_text::spf_failed(
						self.refusal_detail,
						ip,
						domain.as_deref().unwrap_or("unknown"),
					));
				}
				crate::spf::SpfOutcome::TempError => {
					return Err(refusal_text::spf_unavailable(
						self.refusal_detail,
						ip,
						domain.as_deref().unwrap_or("unknown"),
					));
				}
				outcome => {
					auth_headers.push_str(&format!(
						"Received-SPF: {} (domain of {}) client-ip={ip}\r\n",
						outcome.as_str(),
						domain.as_deref().unwrap_or("unknown"),
					));

					// DKIM is recorded; DMARC decides policy.
					let dkim_results =
						crate::dkim::verify_message(dns.as_ref(), &message.data).await;

					let author = crate::dmarc::author::author_domain(&message.data);
					let from = match &author {
						crate::dmarc::author::AuthorDomain::One(domain) => Some(domain.clone()),
						_ => None,
					};
					let envelope = message
						.reverse_path
						.rsplit_once('@')
						.map(|(_, domain)| domain.to_ascii_lowercase());
					passed = sender_passed(outcome, envelope.as_deref(), &dkim_results);
					// SPF passed for the envelope domain only when it checked that domain.
					let spf_for_envelope = outcome == crate::spf::SpfOutcome::Pass
						&& domain.as_deref().map(str::to_ascii_lowercase) == envelope;
					verified =
						verified_domain(spf_for_envelope, envelope.as_deref(), &dkim_results);
					let (dmarc, published, aligned) = match &author {
						crate::dmarc::author::AuthorDomain::One(from) => {
							crate::dmarc::evaluate_aligned(
								dns.as_ref(),
								from,
								(outcome, domain.as_deref()),
								&dkim_results,
							)
							.await
						}
						// RFC 7489 section 6.6.1: several From domains
						// each have a policy; the strictest of those
						// that fail applies.
						crate::dmarc::author::AuthorDomain::Multiple(domains) => {
							let (dmarc, published) = crate::dmarc::evaluate_domains(
								dns.as_ref(),
								domains,
								(outcome, domain.as_deref()),
								&dkim_results,
							)
							.await;
							(dmarc, published, crate::dmarc::Aligned::default())
						}
						// More domains than are evaluated: a reject among
						// those read applies; any other answer is the
						// permerror of an unreadable From.
						crate::dmarc::author::AuthorDomain::TooManyDomains(domains) => {
							let (dmarc, published) = crate::dmarc::evaluate_domains(
								dns.as_ref(),
								domains,
								(outcome, domain.as_deref()),
								&dkim_results,
							)
							.await;
							let (dmarc, published) = match dmarc {
								crate::dmarc::DmarcOutcome::Reject => (dmarc, published),
								_ => (crate::dmarc::DmarcOutcome::PermError, None),
							};
							(dmarc, published, crate::dmarc::Aligned::default())
						}
						// No From header: nothing to align.
						crate::dmarc::author::AuthorDomain::Missing => (
							crate::dmarc::DmarcOutcome::PermError,
							None,
							crate::dmarc::Aligned::default(),
						),
						// A From with no readable domain: permerror, and
						// the message is filed as a quarantine policy
						// would file it (see `action` below).
						crate::dmarc::author::AuthorDomain::Unreadable => (
							crate::dmarc::DmarcOutcome::PermError,
							None,
							crate::dmarc::Aligned::default(),
						),
					};
					// Record DMARC result for aggregate reporting.
					if let (Some(report_data_dir), Some(from_domain)) = (&self.report_dir, &from) {
						let disposition = match &dmarc {
							crate::dmarc::DmarcOutcome::Reject => "reject",
							crate::dmarc::DmarcOutcome::Quarantine => "quarantine",
							_ => "none",
						};
						let ts = std::time::SystemTime::now()
							.duration_since(std::time::UNIX_EPOCH)
							.map(|d| d.as_secs())
							.unwrap_or(0);
						let best_dkim = dkim_results.first();
						let dkim_signatures: Vec<_> = dkim_results
							.iter()
							.filter_map(|result| {
								Some(crate::dmarc::report::SignatureResult {
									result: result.outcome.as_str().to_owned(),
									domain: result.domain.clone()?,
								})
							})
							.take(crate::dmarc::report::MAX_AUTH_SIGNATURES)
							.collect();
						let record = crate::dmarc::report::DeliveryRecord {
							timestamp: ts,
							source_ip: peer.map(|p| p.to_string()).unwrap_or_default(),
							envelope_from: domain.as_deref().unwrap_or("").to_owned(),
							header_from: from_domain.clone(),
							spf: outcome.as_str().to_owned(),
							dkim: best_dkim
								.map(|r| r.outcome.as_str())
								.unwrap_or("none")
								.to_owned(),
							dkim_domain: best_dkim
								.and_then(|r| r.domain.clone())
								.unwrap_or_default(),
							dmarc: dmarc.as_str().to_owned(),
							disposition: disposition.to_owned(),
							policy_domain: from_domain.clone(),
							// What the evaluated record published, for
							// the report's `<policy_published>`; empty
							// when no record applied.
							published_policy: published
								.map(|policy| policy.policy.to_owned())
								.unwrap_or_default(),
							published_subdomain_policy: published
								.map(|policy| policy.subdomain_policy.to_owned())
								.unwrap_or_default(),
							pct: published.map_or(100, |policy| policy.pct),
							spf_aligned: Some(aligned.spf),
							dkim_aligned: Some(aligned.dkim),
							dkim_results: dkim_signatures,
						};
						let today = crate::dmarc::aggregate::unix_to_day(record.timestamp);
						crate::dmarc::aggregate::record_delivery(report_data_dir, &today, &record);
					}

					// An unreadable From is filed as a quarantine policy would
					// file it, never refused: the sender cannot be checked, and
					// the owner of no domain asked for a refusal.
					// Too many domains are filed the same way, unless one of
					// those read asked for a refusal.
					let action = match &author {
						crate::dmarc::author::AuthorDomain::TooManyDomains(_)
							if dmarc == crate::dmarc::DmarcOutcome::Reject =>
						{
							dmarc
						}
						crate::dmarc::author::AuthorDomain::Unreadable
						| crate::dmarc::author::AuthorDomain::TooManyDomains(_) => {
							crate::dmarc::DmarcOutcome::Quarantine
						}
						_ => dmarc,
					};
					match action {
						crate::dmarc::DmarcOutcome::Reject => {
							self.metrics.rejected(crate::metrics::RejectReason::Dmarc);
							self.train_corpus(message, peer, true);
							return Err(refusal_text::dmarc_rejected(
								self.refusal_detail,
								from.as_deref().unwrap_or("the From domain"),
								published,
							));
						}
						crate::dmarc::DmarcOutcome::Quarantine => {
							// The domain owner's policy is not a judgement of
							// the content, so the message does not train the
							// spam corpus; it is accepted and filed in Junk.
							tracing::info!(
								from = from.as_deref().unwrap_or("unknown"),
								"dmarc: the domain asks for quarantine, routing to Junk"
							);
							message.mailbox = Some("Junk".to_string());
						}
						crate::dmarc::DmarcOutcome::TempError => {
							return Err(refusal_text::dmarc_unavailable(
								self.refusal_detail,
								from.as_deref(),
							));
						}
						_ => {}
					}

					// DKIM, ARC and reverse DNS, as the recipients' scopes ask:
					// a refusal here, or entries for the header below.
					let strict = self
						.strict_checks(
							dns.as_ref(),
							&message.data,
							ip,
							from.as_deref(),
							&dkim_results,
							self.checks(message),
						)
						.await?;

					let mut methods: Vec<String> = Vec::new();

					let mut spf_result = format!("spf={}", outcome.as_str());
					if let Some(domain) = &domain {
						// RFC 8601 names the HELO identity of a null sender
						// `smtp.helo`; the MAIL FROM domain is `smtp.mailfrom`.
						let property = if message.reverse_path.is_empty() {
							"smtp.helo"
						} else {
							"smtp.mailfrom"
						};
						spf_result.push_str(&format!(" {property}={domain}"));
					}
					methods.push(spf_result);

					if dkim_results.is_empty() {
						methods.push("dkim=none".to_string());
					} else {
						for dkim in &dkim_results {
							let mut entry = format!("dkim={}", dkim.outcome.as_str());
							if let Some(d) = &dkim.domain {
								entry.push_str(&format!(" header.d={d}"));
							}
							methods.push(entry);
						}
					}

					let mut dmarc_result = format!("dmarc={}", dmarc.as_str());
					if let Some(from) = &from {
						dmarc_result.push_str(&format!(" header.from={from}"));
					}
					methods.push(dmarc_result);
					methods.extend(strict);

					auth_headers.push_str(&format_auth_results(&self.hostname, &methods));

					// ARC: seal this hop so downstream forwarders can
					// trust our authentication results even if they
					// break SPF/DKIM. cv reflects any inbound chain.
					if let Some(sealer) = &self.arc_sealer {
						// A seal that says `cv=fail` closes the chain for
						// ever, so it is written only when the chain is
						// known to be broken. A DNS that failed for a moment
						// leaves the chain unknown, and nothing is sealed
						// then: the message goes on with the results it has.
						match crate::arc::validate::validate_checked(dns.as_ref(), &message.data)
							.await
						{
							Ok(cv) => {
								let prior = crate::arc::chain::extract(&message.data)
									.ok()
									.flatten()
									.unwrap_or_default();
								let summary = methods.join("; ");
								if let Some(arc_headers) =
									sealer.seal(&message.data, &summary, &prior, cv)
								{
									auth_headers.push_str(&arc_headers);
								}
							}
							Err(crate::spf::DnsFailure::Temporary) => {
								tracing::warn!(
									"the ARC chain could not be checked because DNS failed for a moment; the message is not sealed"
								);
							}
						}
					}
				}
			}
		}
		Ok((auth_headers, passed, verified))
	}
}

/// Whether this hop authenticated the envelope sender, the address an
/// auto-reply goes to: SPF passed for its domain, or a DKIM signature
/// passed for a domain that shares its organizational domain (relaxed
/// alignment, RFC 7489 section 3.1). A signature by the From domain counts
/// only through that alignment: anyone can sign mail From a domain of
/// their own while putting someone else's address in MAIL FROM, and a
/// pass for the From would then aim the reply at that someone. Everything
/// here comes from this message's own checks, never from its headers.
pub(super) fn sender_passed(
	spf: crate::spf::SpfOutcome,
	envelope: Option<&str>,
	dkim: &[crate::dkim::DkimResult],
) -> bool {
	use crate::dmarc::organizational_domain as org;
	let Some(envelope) = envelope else {
		return false;
	};
	if spf == crate::spf::SpfOutcome::Pass {
		return true;
	}
	let owner = org(envelope);
	dkim.iter().any(|result| {
		result.outcome == crate::dkim::DkimOutcome::Pass
			&& result
				.domain
				.as_deref()
				.is_some_and(|domain| org(&domain.to_ascii_lowercase()) == owner)
	})
}
