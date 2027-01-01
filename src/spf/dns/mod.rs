//! DNS access for SPF evaluation, behind a trait for testability.

use std::net::IpAddr;
use std::pin::Pin;

use hickory_resolver::config::{ProtocolConfig, ResolveHosts, ResolverConfig, ResolverOpts};

use crate::dane::rrset::TlsaRrset;
use crate::dns::provider::RecordKind;

pub(crate) mod failure;
mod tlsa_log;

#[cfg(test)]
mod tests;

/// Build a `ResolverConfig` from the system configuration (`/etc/resolv.conf`
/// on Unix, the registry on Windows) keeping only the TCP connection of each
/// name server. The UDP connection is dropped because, behind
/// systemd-resolved's stub, a DNSSEC-validating reply can come back truncated
/// to the EDNS UDP size and hickory decodes the whole UDP message before
/// noticing the TC bit, so the lookup fails without ever retrying over TCP.
pub(crate) fn system_resolver_config() -> std::io::Result<ResolverConfig> {
	let (config, _opts) =
		hickory_resolver::system_conf::read_system_conf().map_err(std::io::Error::other)?;
	Ok(keep_only_tcp(config))
}

/// Build the resolver options the system resolver uses: defaults from
/// `/etc/resolv.conf`, DNSSEC validation enabled, and the hosts file never
/// consulted. The lookups made here (SPF, MX, DANE, `verify-dns`, the PTR
/// check of `init`) are about what the world sees, so a line in
/// `/etc/hosts` must not answer them.
pub(crate) fn system_resolver_options() -> ResolverOpts {
	let (_config, mut opts) = hickory_resolver::system_conf::read_system_conf()
		.map_err(std::io::Error::other)
		.unwrap();
	opts.validate = true;
	opts.use_hosts_file = ResolveHosts::Never;
	opts
}

fn keep_only_tcp(mut config: ResolverConfig) -> ResolverConfig {
	for server in &mut config.name_servers {
		server.connections = server
			.connections
			.iter()
			.filter(|connection| matches!(connection.protocol, ProtocolConfig::Tcp))
			.cloned()
			.collect();
	}
	config
}

/// Build a `TokioResolver` from the system configuration, TCP-only, with
/// DNSSEC validation enabled. Every hickory resolver that resolves names
/// from the host (`SystemDns` for SPF, `MxConnector` for the queue) goes
/// through this so the systemd-resolved truncation workaround stays in one
/// place.
pub fn system_resolver() -> std::io::Result<hickory_resolver::TokioResolver> {
	build_resolver(system_resolver_config()?, system_resolver_options())
}

fn build_resolver(
	config: ResolverConfig,
	opts: ResolverOpts,
) -> std::io::Result<hickory_resolver::TokioResolver> {
	let mut builder = hickory_resolver::TokioResolver::builder_with_config(
		config,
		hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
	);
	*builder.options_mut() = opts;
	builder.build().map_err(std::io::Error::other)
}

/// A DNS query failure as SPF distinguishes them (RFC 7208 section 2.6.6/7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFailure {
	/// Transient lookup problem: evaluation yields `temperror`.
	Temporary,
}

/// An SRV record: where a service is offered, and how a client should
/// prefer that offer over the others of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
	/// The priority of the offer: the lower the number, the sooner a
	/// client tries it.
	pub priority: u16,
	/// The weight of the offer among the offers that share a priority.
	pub weight: u16,
	/// The port the service is reached at.
	pub port: u16,
	/// The canonical name of the host that offers the service, without the
	/// trailing dot, or `.` when the service is decidedly not available at
	/// this name (RFC 2782).
	pub target: String,
}

type LookupResult<T> = Result<T, DnsFailure>;
/// The answer of one lookup, which may be pending.
pub type Lookup<'a, T> = Pin<Box<dyn Future<Output = LookupResult<T>> + Send + 'a>>;

/// The queries the mail evaluation needs, behind a trait so the tests can
/// answer them without a network. A name that does not exist returns an
/// empty vector, not an error.
///
/// The SRV query is the exception: its default implementation reports a
/// temporary failure, because a resolver that cannot answer for SRV proves
/// nothing about the name.
pub trait DnsLookup: Send + Sync {
	/// TXT records of a name.
	fn txt(&self, name: &str) -> Lookup<'_, Vec<String>>;
	/// A/AAAA addresses of a name.
	fn addresses(&self, name: &str) -> Lookup<'_, Vec<IpAddr>>;
	/// MX exchange hostnames of a name.
	fn mx(&self, name: &str) -> Lookup<'_, Vec<String>>;
	/// The SRV records of a name: every offer the name publishes, with the
	/// priority, the weight, the port and the canonical target of the
	/// offer.
	///
	/// The default implementation reports a temporary failure. A resolver
	/// that does not answer for SRV proves nothing about the name, and an
	/// empty list would be read as "the service is not published", which
	/// is a claim the resolver never made.
	fn srv(&self, _name: &str) -> Lookup<'_, Vec<SrvRecord>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	/// The TLSA RRset of a name (the full owner name, e.g.
	/// `_25._tcp.mx.example.com`), classified by
	/// [`crate::dane::rrset::classify`].
	///
	/// DANE MUST NOT trust unvalidated TLSA (RFC 7672 §2.1): records count
	/// only when the DNS response was authenticated (DNSSEC "secure"). The
	/// default implementation reports no RRset, so a resolver without DNSSEC
	/// support never enables DANE enforcement.
	fn tlsa(&self, _name: &str) -> Lookup<'_, TlsaRrset> {
		Box::pin(async { Ok(TlsaRrset::Absent) })
	}
	/// The records of `name` of a type none of the other queries returns
	/// (`CNAME`, `CAA` or `TLSA`), each in presentation form, whatever their
	/// DNSSEC status: a report of what is published, not an input to a
	/// delivery decision.
	///
	/// The default implementation fails, like [`DnsLookup::srv`].
	fn values(&self, _name: &str, _kind: &RecordKind) -> Lookup<'_, Vec<String>> {
		Box::pin(async { Err(DnsFailure::Temporary) })
	}
	/// PTR (reverse DNS) records for an IP address: every name the address
	/// points at, in lower case without a trailing dot. A reverse lookup that
	/// yields no answer returns an empty vector, not an error. The default
	/// implementation returns no records so a fixture that does not care
	/// about reverse DNS keeps compiling.
	fn ptr(&self, _ip: IpAddr) -> Lookup<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	/// The life left in the resolver's negative answer for `name`, when it
	/// gives one: the seconds its "no such name" is still good for (RFC 2308
	/// section 5). A resolver that answers with the records, or that does
	/// not say, reports none.
	///
	/// The default implementation reports none, so a fixture that does not
	/// care about negative caching keeps compiling.
	fn negative_ttl(&self, _name: &str) -> Lookup<'_, Option<u32>> {
		Box::pin(async { Ok(None) })
	}
}

/// Real resolver on top of hickory.
pub struct SystemDns {
	resolver: hickory_resolver::TokioResolver,
	/// The same name servers without DNSSEC validation, for PTR only (see
	/// [`DnsLookup::ptr`] below).
	reverse: hickory_resolver::TokioResolver,
}

impl SystemDns {
	/// Build from the system DNS configuration. Goes through the shared
	/// `system_resolver` so the TCP-only + DNSSEC contract stays in one place.
	///
	/// Validation is required so DANE can trust TLSA records (RFC 7672 §2.1):
	/// the resolver authenticates responses against the IANA root trust anchor
	/// and stamps each answer with its DNSSEC proof. Validation needs an
	/// upstream resolver that returns DNSSEC records (the EDNS DO bit is set);
	/// against a non-validating-aware path, answers come back unauthenticated
	/// and TLSA lookups yield nothing, so DANE simply does not engage.
	pub fn from_system() -> std::io::Result<Self> {
		Self::with_config(system_resolver_config()?, system_resolver_options())
	}

	/// Like [`Self::from_system`], without the resolver's answer cache:
	/// for a caller that polls for a record it just published, where a
	/// cached "no such name" would hide the record for its whole TTL.
	pub fn uncached_from_system() -> std::io::Result<Self> {
		let mut opts = system_resolver_options();
		opts.cache_size = 0;
		Self::with_config(system_resolver_config()?, opts)
	}

	/// Build over explicit name servers and options; [`Self::from_system`]
	/// passes the host's. This also allows callers to select explicit name
	/// servers without changing the process-wide resolver configuration.
	pub fn with_config(config: ResolverConfig, opts: ResolverOpts) -> std::io::Result<Self> {
		let mut reverse_opts = opts.clone();
		reverse_opts.validate = false;
		Ok(SystemDns {
			resolver: build_resolver(config.clone(), opts)?,
			reverse: build_resolver(config, reverse_opts)?,
		})
	}

	async fn lookup(
		&self,
		name: &str,
		record_type: hickory_resolver::proto::rr::RecordType,
	) -> LookupResult<Vec<hickory_resolver::proto::rr::RData>> {
		use hickory_resolver::net::{DnsError, NetError};
		let Some(fqdn) = wire_name(name) else {
			return Ok(Vec::new());
		};
		match self.resolver.lookup(fqdn, record_type).await {
			Ok(lookup) => Ok(lookup
				.answers()
				.iter()
				.map(|record| record.data.clone())
				.collect()),
			Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
			Err(NetError::Dns(DnsError::Nsec { proof, .. })) if denial_is_empty(proof) => {
				Ok(Vec::new())
			}
			Err(error) => {
				failure::note(failure::classify(&error));
				Err(DnsFailure::Temporary)
			}
		}
	}
}

/// The name as a query for the resolver, or `None` when it cannot be put on
/// the wire. Such a name never reaches a server, and a retry cannot change
/// that: it is an absence (RFC 7208 section 4.3 reads a malformed domain as
/// `none`), not a temporary failure. The conversion is the one the resolver
/// applies to a string, so an internationalized name is still looked up
/// under its punycode form.
fn wire_name(name: &str) -> Option<hickory_resolver::proto::rr::Name> {
	// A trailing dot already ends the name (RFC 7208 section 4.8): one more
	// would make the name malformed, so it is taken off before the root dot
	// is added.
	let name = name.strip_suffix('.').unwrap_or(name);
	if name.is_empty() {
		return None;
	}
	hickory_resolver::proto::rr::Name::from_utf8(format!("{name}.")).ok()
}

/// Whether a denial with this DNSSEC proof is an empty answer. A denial
/// proven `Secure`, or one from a zone that is not signed (`Insecure`), says
/// the name has no records. A denial that failed validation (`Bogus`) or
/// could not be judged (`Indeterminate`) says nothing reliable, so it is a
/// temporary failure.
fn denial_is_empty(proof: hickory_resolver::proto::dnssec::Proof) -> bool {
	use hickory_resolver::proto::dnssec::Proof;
	matches!(proof, Proof::Secure | Proof::Insecure)
}

/// The canonical form of the target of an SRV record: the root stays the
/// root, because a target of `.` says the service is decidedly not
/// available there, and every other name loses its trailing dot and its
/// case, like every other name of the repository.
fn canonical_target(name: &hickory_resolver::proto::rr::Name) -> String {
	if name.is_root() {
		return ".".to_string();
	}
	crate::dns::names::canonical_name(&name.to_utf8())
}

impl DnsLookup for SystemDns {
	fn txt(&self, name: &str) -> Lookup<'_, Vec<String>> {
		let name = name.to_string();
		Box::pin(async move {
			use hickory_resolver::proto::rr::{RData, RecordType};
			let records = self.lookup(&name, RecordType::TXT).await?;
			Ok(records
				.iter()
				.filter_map(|data| match data {
					RData::TXT(txt) => Some(
						txt.txt_data
							.iter()
							.map(|chunk| String::from_utf8_lossy(chunk).to_string())
							.collect::<Vec<_>>()
							.concat(),
					),
					_ => None,
				})
				.collect())
		})
	}

	fn addresses(&self, name: &str) -> Lookup<'_, Vec<IpAddr>> {
		let name = name.to_string();
		Box::pin(async move {
			use hickory_resolver::net::{DnsError, NetError};
			let Some(fqdn) = wire_name(&name) else {
				return Ok(Vec::new());
			};
			match self.resolver.lookup_ip(fqdn).await {
				Ok(lookup) => Ok(lookup.iter().collect()),
				Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
				Err(NetError::Dns(DnsError::Nsec { proof, .. })) if denial_is_empty(proof) => {
					Ok(Vec::new())
				}
				Err(error) => {
					failure::note(failure::classify(&error));
					Err(DnsFailure::Temporary)
				}
			}
		})
	}

	fn mx(&self, name: &str) -> Lookup<'_, Vec<String>> {
		let name = name.to_string();
		Box::pin(async move {
			use hickory_resolver::proto::rr::{RData, RecordType};
			let records = self.lookup(&name, RecordType::MX).await?;
			Ok(records
				.iter()
				.filter_map(|data| match data {
					RData::MX(mx) => Some(mx.exchange.to_utf8().trim_end_matches('.').to_string()),
					_ => None,
				})
				.collect())
		})
	}

	fn srv(&self, name: &str) -> Lookup<'_, Vec<SrvRecord>> {
		let name = name.to_string();
		Box::pin(async move {
			use hickory_resolver::proto::rr::{RData, RecordType};
			let records = self.lookup(&name, RecordType::SRV).await?;
			Ok(records
				.iter()
				.filter_map(|data| match data {
					RData::SRV(srv) => Some(SrvRecord {
						priority: srv.priority,
						weight: srv.weight,
						port: srv.port,
						target: canonical_target(&srv.target),
					}),
					_ => None,
				})
				.collect())
		})
	}

	fn values(&self, name: &str, kind: &RecordKind) -> Lookup<'_, Vec<String>> {
		let name = name.to_string();
		let kind = kind.clone();
		Box::pin(async move {
			use hickory_resolver::proto::rr::{RData, RecordType};
			let record_type = match kind {
				RecordKind::Cname => RecordType::CNAME,
				RecordKind::Caa => RecordType::CAA,
				RecordKind::Tlsa => RecordType::TLSA,
				_ => return Err(DnsFailure::Temporary),
			};
			let records = self.lookup(&name, record_type).await?;
			Ok(records
				.iter()
				.filter(|data| data.record_type() == record_type)
				.filter_map(|data| match data {
					RData::CNAME(cname) => {
						Some(cname.0.to_utf8().trim_end_matches('.').to_ascii_lowercase())
					}
					RData::CAA(caa) => Some(caa.to_string()),
					RData::TLSA(tlsa) => Some(tlsa.to_string()),
					_ => None,
				})
				.collect())
		})
	}

	fn tlsa(&self, name: &str) -> Lookup<'_, TlsaRrset> {
		let name = name.to_string();
		Box::pin(async move {
			use crate::dane::rrset::{TlsaAnswer, Validation};
			use hickory_resolver::net::{DnsError, NetError};
			use hickory_resolver::proto::dnssec::Proof;
			use hickory_resolver::proto::rr::{RData, RecordType};
			let Some(fqdn) = wire_name(&name) else {
				return Ok(TlsaRrset::Absent);
			};
			let lookup = match self.resolver.lookup(fqdn, RecordType::TLSA).await {
				Ok(lookup) => lookup,
				Err(NetError::Dns(DnsError::Nsec { proof, .. })) if denial_is_empty(proof) => {
					tlsa_log::log_denied(&name, proof);
					return Ok(TlsaRrset::Absent);
				}
				Err(NetError::Dns(DnsError::NoRecordsFound(none))) => {
					let kinds: Vec<RecordType> = none
						.authorities
						.iter()
						.flat_map(|records| records.iter())
						.map(|record| record.data.record_type())
						.collect();
					tlsa_log::log_absent(&name, &kinds);
					return Ok(TlsaRrset::Absent);
				}
				Err(error) => {
					tlsa_log::log_failure(&name, &error);
					return Err(DnsFailure::Temporary);
				}
			};
			let answers: Vec<TlsaAnswer> = lookup
				.answers()
				.iter()
				.filter_map(|record| match &record.data {
					RData::TLSA(tlsa) => Some(TlsaAnswer {
						validation: match record.proof {
							Proof::Secure => Validation::Secure,
							Proof::Insecure => Validation::Insecure,
							Proof::Bogus => Validation::Bogus,
							Proof::Indeterminate => Validation::Indeterminate,
						},
						usage: u8::from(tlsa.cert_usage),
						selector: u8::from(tlsa.selector),
						matching_type: u8::from(tlsa.matching),
						data: tlsa.cert_data.clone(),
					}),
					_ => None,
				})
				.collect();
			let classified = crate::dane::rrset::classify(&answers);
			if classified.is_err() {
				tlsa_log::log_bogus(&name);
			}
			classified
		})
	}

	/// Unvalidated: nothing trusts a PTR because of DNSSEC (the name is
	/// only believed once it resolves back), most of the reverse tree is
	/// unsigned, and hickory reports some unsigned `ip6.arpa` answers as
	/// bogus, which turned every such IPv6 lookup into a failure.
	fn ptr(&self, ip: IpAddr) -> Lookup<'_, Vec<String>> {
		Box::pin(async move {
			use hickory_resolver::net::{DnsError, NetError};
			use hickory_resolver::proto::rr::RData;
			match self.reverse.reverse_lookup(ip).await {
				Ok(lookup) => Ok(lookup
					.answers()
					.iter()
					.filter_map(|record| match &record.data {
						RData::PTR(ptr) => {
							Some(ptr.0.to_utf8().trim_end_matches('.').to_ascii_lowercase())
						}
						_ => None,
					})
					.collect()),
				Err(NetError::Dns(DnsError::NoRecordsFound(_))) => Ok(Vec::new()),
				Err(error) => {
					failure::note(failure::classify(&error));
					Err(DnsFailure::Temporary)
				}
			}
		})
	}

	/// The negative answer the resolver holds for `name` says how long it
	/// is good for: the SOA of the zone carries that life (RFC 2308 section
	/// 5), and the resolver hands it over with the answer. A name that
	/// resolves, or a failure that is not a denial, says nothing.
	fn negative_ttl(&self, name: &str) -> Lookup<'_, Option<u32>> {
		let name = name.to_string();
		Box::pin(async move {
			use hickory_resolver::net::{DnsError, NetError};
			use hickory_resolver::proto::rr::RecordType;
			match self
				.resolver
				.lookup(format!("{name}."), RecordType::TXT)
				.await
			{
				Ok(_) => Ok(None),
				Err(NetError::Dns(DnsError::NoRecordsFound(no_records))) => {
					Ok(no_records.negative_ttl)
				}
				Err(_) => Ok(None),
			}
		})
	}
}
