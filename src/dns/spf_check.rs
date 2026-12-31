//! Whether the SPF record of a domain authorises this server, judged by the
//! evaluator the server itself uses for inbound mail.

use std::net::IpAddr;

use crate::dns::txt::txt_logical;
use crate::spf::failure::observed;
use crate::spf::{DnsLookup, Lookup, SpfOutcome, SrvRecord};

use super::check_host::public_addresses;
use super::{Check, Server};

/// The answers of `inner`, with each TXT value read as its logical value. A
/// provider may hand a record back in presentation form, quoted, and the
/// evaluator matches the text of `v=spf1` exactly. The inbound evaluator reads
/// the joined chunks of the wire form and never sees the quotes.
struct Logical<'a>(&'a dyn DnsLookup);

impl DnsLookup for Logical<'_> {
	fn txt(&self, name: &str) -> Lookup<'_, Vec<String>> {
		let answer = self.0.txt(name);
		Box::pin(async move {
			answer
				.await
				.map(|texts| texts.iter().map(|text| txt_logical(text)).collect())
		})
	}

	fn addresses(&self, name: &str) -> Lookup<'_, Vec<IpAddr>> {
		self.0.addresses(name)
	}

	fn mx(&self, name: &str) -> Lookup<'_, Vec<String>> {
		self.0.mx(name)
	}

	fn srv(&self, name: &str) -> Lookup<'_, Vec<SrvRecord>> {
		self.0.srv(name)
	}

	fn tlsa(&self, name: &str) -> Lookup<'_, crate::dane::rrset::TlsaRrset> {
		self.0.tlsa(name)
	}

	fn ptr(&self, ip: IpAddr) -> Lookup<'_, Vec<String>> {
		self.0.ptr(ip)
	}

	fn negative_ttl(&self, name: &str) -> Lookup<'_, Option<u32>> {
		self.0.negative_ttl(name)
	}
}

/// Evaluate the SPF of `domain` for each address the server sends from.
/// `found` is the check of the record being there, and stays as it is when
/// every address passes. An address that does not pass is drift whatever the
/// others do; a `temperror` with no such address leaves the answer unknown,
/// and so does knowing no public address to evaluate the record for.
pub(super) async fn authorises(
	domain: &str,
	found: Check,
	server: &Server<'_>,
	dns: &dyn DnsLookup,
) -> Check {
	let (addresses, failure) = observed(public_addresses(
		server.hostname,
		server.public_ipv4,
		server.public_ipv6,
		dns,
	))
	.await;
	let Ok(addresses) = addresses else {
		return Check::failed("SPF", domain, failure);
	};
	if addresses.is_empty() {
		return Check::unverified(
			"SPF",
			domain,
			"no public address is known: set `public_ipv4` or `public_ipv6` to evaluate the record",
		);
	}
	let sender = format!("postmaster@{domain}");
	let mut unknown = None;
	// At most 8 addresses are evaluated: each one costs a whole SPF
	// evaluation, and a name can resolve to many.
	for ip in addresses.into_iter().take(8) {
		let (outcome, failure) = observed(crate::spf::check_host(
			&Logical(dns),
			ip,
			domain,
			&sender,
			server.hostname,
		))
		.await;
		match outcome {
			SpfOutcome::Pass => {}
			SpfOutcome::TempError => unknown = Some(failure),
			other => {
				let outcome = other.as_str();
				let detail = format!("{outcome} for {ip}: {}", found.detail);
				return Check::missing("SPF", domain, detail);
			}
		}
	}
	match unknown {
		Some(failure) => Check::failed("SPF", domain, failure),
		None => found,
	}
}
