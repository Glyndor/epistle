//! `check_host`: the hostname's address and reverse-DNS checks, sibling of
//! [`super::check_domain`]. Pulled out so `mod.rs` stays under the per-file
//! code-line limit.
//!
//! The function returns the same [`Check`] enum as `check_domain` so the
//! verify-dns report can list both under their own header and feed the same
//! `all_ok` accumulator without special-casing.
//!
//! Two checks per address concern two different audiences: an `A`/`AAAA`
//! line under "hostname:" says the host is reachable on that protocol; a
//! `PTR` line under the same header says the IP identifies itself by the
//! same name. Receivers check both halves of the round trip: a hostname
//! without an address bounces, an IP without a forward-confirmed PTR
//! gets reputation-penalised.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::spf::failure::{FailureClass, observed};
use crate::spf::{DnsFailure, DnsLookup};
use crate::webhook::destination::is_private;

use super::Check;

/// The checks of [`check_host`] with the answers each verdict comes from.
pub(crate) struct HostChecks {
	/// The addresses of the hostname, `None` when the lookup failed.
	pub(crate) resolved: Option<Vec<IpAddr>>,
	/// The `A` and `AAAA` lines, judged on `resolved`.
	pub(crate) address: Vec<Check>,
	/// The `PTR` lines, each with the names it read, `None` when that lookup
	/// failed.
	pub(crate) ptr: Vec<(Check, Option<Vec<String>>)>,
}

/// Check the hostname's A/AAAA and reverse DNS. `public_ipv4` / `public_ipv6`
/// come from the optional config fields; when both are `None`, the hostname
/// is resolved on the fly and whatever it says is treated as the truth.
///
/// Order of checks:
///  1. one `A` and/or `AAAA` line (depending on which addresses are
///     configured or resolved);
///  2. one `PTR` line per address. A resolved address that is not public (the
///     answer of split DNS behind NAT) is skipped: its reverse name says
///     nothing about the address mail leaves from.
///
/// The forward-confirmation check on `PTR` looks the hostname back up, so a
/// broken round trip is reported even when both halves exist independently.
pub async fn check_host(
	hostname: &str,
	public_ipv4: Option<Ipv4Addr>,
	public_ipv6: Option<Ipv6Addr>,
	dns: &dyn DnsLookup,
) -> Vec<Check> {
	let read = read_host(hostname, public_ipv4, public_ipv6, dns).await;
	read.address
		.into_iter()
		.chain(read.ptr.into_iter().map(|(check, _)| check))
		.collect()
}

/// [`check_host`], keeping the answers each verdict comes from. The hostname
/// is resolved once for the address lines, and each address has one reverse
/// lookup.
pub(crate) async fn read_host(
	hostname: &str,
	public_ipv4: Option<Ipv4Addr>,
	public_ipv6: Option<Ipv6Addr>,
	dns: &dyn DnsLookup,
) -> HostChecks {
	let configured = [public_ipv4.map(IpAddr::V4), public_ipv6.map(IpAddr::V6)]
		.into_iter()
		.flatten()
		.collect::<Vec<_>>();
	let has_configured = !configured.is_empty();

	// Resolve the hostname even when the addresses are pinned: the pinned
	// ones are judged against what it resolves to. A failed resolve is an
	// error line, not a fatal: the operator may be running the check before
	// the A/AAAA have propagated.
	let (answer, failure) = observed(dns.addresses(hostname)).await;
	let resolved = answer.ok();
	if resolved.is_none() && !has_configured {
		return HostChecks {
			resolved: None,
			address: vec![Check::failed("A/AAAA", hostname, failure)],
			ptr: Vec::new(),
		};
	}
	let address = address_checks(hostname, public_ipv4, public_ipv6, &resolved, failure);

	let addresses = if has_configured {
		configured
	} else {
		resolved.clone().unwrap_or_default()
	};
	let mut ptr = Vec::with_capacity(addresses.len());
	for ip in addresses {
		if !has_configured && is_private(ip) {
			ptr.push((behind_nat(ip), None));
		} else {
			ptr.push(ptr_check(hostname, ip, dns).await);
		}
	}
	HostChecks {
		resolved,
		address,
		ptr,
	}
}

/// The `PTR` line of a resolved address that is not public.
fn behind_nat(ip: IpAddr) -> Check {
	let key = if ip.is_ipv4() {
		"public_ipv4"
	} else {
		"public_ipv6"
	};
	Check::skipped(
		format!("PTR {ip}"),
		ip.to_string(),
		format!("set `{key}` to check the reverse name from behind NAT"),
	)
}

/// The addresses mail leaves the server from: the configured ones, or the
/// public ones the hostname resolves to when none is configured. Empty when
/// neither gives any.
pub(super) async fn public_addresses(
	hostname: &str,
	public_ipv4: Option<Ipv4Addr>,
	public_ipv6: Option<Ipv6Addr>,
	dns: &dyn DnsLookup,
) -> Result<Vec<IpAddr>, DnsFailure> {
	let mut addresses: Vec<IpAddr> = [public_ipv4.map(IpAddr::V4), public_ipv6.map(IpAddr::V6)]
		.into_iter()
		.flatten()
		.collect();
	if addresses.is_empty() {
		addresses = dns.addresses(hostname).await?;
		addresses.retain(|ip| !is_private(*ip));
	}
	Ok(addresses)
}

/// Emit the `A` and `AAAA` lines under the hostname header. When the operator
/// configured an address, it must match what the hostname resolves to; when
/// not, the resolved addresses are reported as-is (or `Missing` when the
/// hostname does not resolve at all).
fn address_checks(
	hostname: &str,
	public_ipv4: Option<Ipv4Addr>,
	public_ipv6: Option<Ipv6Addr>,
	resolved: &Option<Vec<IpAddr>>,
	failure: Option<FailureClass>,
) -> Vec<Check> {
	let mut checks = Vec::new();

	if let Some(expected) = public_ipv4 {
		checks.push(address_check(
			"A",
			hostname,
			IpAddr::V4(expected),
			resolved,
			failure,
		));
	}
	if let Some(expected) = public_ipv6 {
		checks.push(address_check(
			"AAAA",
			hostname,
			IpAddr::V6(expected),
			resolved,
			failure,
		));
	}

	if public_ipv4.is_none() && public_ipv6.is_none() {
		let resolved_already = resolved.as_deref().unwrap_or_default();
		if resolved_already.is_empty() {
			checks.push(Check::missing(
				"A/AAAA",
				hostname,
				"hostname does not resolve".to_string(),
			));
		} else {
			let listed = resolved_already
				.iter()
				.map(|ip| ip.to_string())
				.collect::<Vec<_>>()
				.join(", ");
			checks.push(Check::ok("A/AAAA", hostname, format!("resolved: {listed}")));
		}
	}

	checks
}

/// One `A` or `AAAA` check: the hostname must resolve to `expected`, and the
/// detail names every address the resolver returned (so an operator who set
/// the right value and a stale sibling at the same time sees the whole set).
/// The answers are those of the one address lookup of the hostname; a failed
/// lookup is reported as such, never as a missing record.
fn address_check(
	kind: &str,
	hostname: &str,
	expected: IpAddr,
	resolved: &Option<Vec<IpAddr>>,
	failure: Option<FailureClass>,
) -> Check {
	match resolved.as_deref() {
		Some(addrs) if addrs.contains(&expected) => {
			if addrs.len() == 1 {
				Check::ok(kind, hostname, expected.to_string())
			} else {
				let listed = addrs
					.iter()
					.map(|ip| ip.to_string())
					.collect::<Vec<_>>()
					.join(", ");
				Check::ok(kind, hostname, format!("{listed} (configured: {expected})"))
			}
		}
		Some([]) => Check::missing(
			kind,
			hostname,
			format!("no {kind} record; expected {expected}"),
		),
		Some(addrs) => {
			let listed = addrs
				.iter()
				.map(|ip| ip.to_string())
				.collect::<Vec<_>>()
				.join(", ");
			Check::missing(
				kind,
				hostname,
				format!("resolves to {listed}, expected {expected}"),
			)
		}
		None => Check::failed(kind, hostname, failure),
	}
}

/// One PTR lookup, classified into a structured outcome. Shared between the
/// `verify-dns` report (which renders each variant as a [`Check`] with the
/// operator-facing text) and the `init` flow's [`crate::dns::detect::PtrReport`]
/// (which renders each variant through `Display`).
///
/// A single source keeps the wording consistent across surfaces: the three
/// operator-facing strings `verify-dns` pins in its tests live here, and the
/// `init` flow borrows the same classification without copying the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtrOutcome {
	/// Forward-confirmed: PTR points at `hostname` and `hostname` resolves
	/// back to `ip`.
	Ok,
	/// No PTR record exists for the IP.
	None,
	/// PTR exists but points at a name other than the expected `hostname`.
	/// Carries the requested host and the joined list of names it
	/// currently points at so the renderer can name both halves.
	PointsElsewhere {
		/// The hostname the operator asked to verify against `ip`.
		expected: String,
		/// The joined list of names the existing PTR records name.
		found: String,
	},
	/// PTR points at `hostname`, but `hostname` does not resolve back to `ip`.
	/// The round trip is broken.
	DoesNotResolveBack,
	/// The DNS lookup itself failed transiently. The PTR status is unknown.
	LookupError,
}

/// Run the three PTR queries once and classify the result. The function does
/// not construct any user-facing text: that is the renderer's job, which keeps
/// the wording consistent between the two callers.
pub(crate) async fn classify_ptr(hostname: &str, ip: IpAddr, dns: &dyn DnsLookup) -> PtrOutcome {
	read_ptr(hostname, ip, dns).await.0
}

/// [`classify_ptr`] with the names the reverse lookup returned, `None` when it
/// failed.
async fn read_ptr(
	hostname: &str,
	ip: IpAddr,
	dns: &dyn DnsLookup,
) -> (PtrOutcome, Option<Vec<String>>) {
	let names = match dns.ptr(ip).await {
		Ok(names) => names,
		Err(_) => return (PtrOutcome::LookupError, None),
	};
	let outcome = if names.is_empty() {
		PtrOutcome::None
	} else if !names.iter().any(|n| n.eq_ignore_ascii_case(hostname)) {
		PtrOutcome::PointsElsewhere {
			expected: hostname.to_string(),
			found: names.join(", "),
		}
	} else {
		match dns.addresses(hostname).await {
			Ok(addrs) if addrs.contains(&ip) => PtrOutcome::Ok,
			Ok(_) => PtrOutcome::DoesNotResolveBack,
			Err(_) => PtrOutcome::LookupError,
		}
	};
	(outcome, Some(names))
}

/// One `PTR` check for `ip`. The detail string is the user-facing error:
/// each failure mode gets its own wording because the fix is different in
/// each case (talk to the IP provider, talk to the DNS provider, talk to
/// neither: the round-trip is broken). The names read come with the check.
pub(super) async fn ptr_check(
	hostname: &str,
	ip: IpAddr,
	dns: &dyn DnsLookup,
) -> (Check, Option<Vec<String>>) {
	let kind = format!("PTR {ip}");
	let ip_str = ip.to_string();
	let kind_ref = &kind;
	let ((outcome, names), failure) = observed(read_ptr(hostname, ip, dns)).await;
	let check = match outcome {
		PtrOutcome::LookupError => Check::failed(kind_ref, ip_str, failure),
		PtrOutcome::None => Check::missing(
			kind_ref,
			ip_str,
			format!("no reverse record; ask the provider of this IP to point it at {hostname}"),
		),
		PtrOutcome::PointsElsewhere { expected, found } => Check::missing(
			kind_ref,
			ip_str,
			format!("points at {found}, not {expected}"),
		),
		PtrOutcome::Ok => Check::ok(kind_ref, ip_str, format!("→ {hostname}")),
		PtrOutcome::DoesNotResolveBack => Check::missing(
			kind_ref,
			ip_str,
			format!("{hostname} does not resolve back to {ip}"),
		),
	};
	(check, names)
}
