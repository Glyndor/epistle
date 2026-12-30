//! The `tls` check: the certificate the server uses and its key are readable
//! and belong together, the certificate is not close
//! to expiry, renewed by something when it is, names the mail hostname, and
//! matches the DANE TLSA record when one is published.

use std::time::{Duration, SystemTime};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio_rustls::rustls::NamedGroup;
use tokio_rustls::rustls::crypto::CryptoProvider;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use super::Ctx;
use super::clock::epoch;
use super::report::{AreaReport, Item, Level};
use crate::cli::stack::certs::Upness;
use crate::config::{Config, Tls};
use crate::tls::TlsError;
use crate::tls::names::covers;

const DAY: i64 = 86_400;

/// Fewer days than this left: warn.
const WARN_DAYS: i64 = 21;

/// Fewer days than this left: fail.
const FAIL_DAYS: i64 = 7;

/// How long after a write the certificate and key may not belong together
/// yet: a renewal replaces one and then the other.
const SETTLING: Duration = Duration::from_secs(60);

/// What the check needs from the leaf certificate.
struct Leaf {
	not_after: i64,
	names: Vec<String>,
	/// The whole chain (DER), leaf first, for the TLSA comparison.
	chain: Vec<Vec<u8>>,
}

/// Fewer days than this left on a certificate nothing renews: warn.
const UNRENEWED_WARN_DAYS: i64 = 14;

/// Check the served certificate with the system resolver.
pub(super) async fn check(ctx: &Ctx) -> AreaReport {
	match crate::spf::SystemDns::from_system() {
		Ok(resolver) => evaluate(ctx, &super::dns_area::TimeoutDns(resolver)).await,
		Err(_) => evaluate(ctx, &NoDns).await,
	}
}

/// Check the served certificate, looking its TLSA record up through `dns`.
pub(super) async fn evaluate(ctx: &Ctx, dns: &dyn crate::spf::DnsLookup) -> AreaReport {
	let config = match ctx.loaded() {
		Ok(config) => config,
		Err(report) => return report,
	};
	let Some(served) = crate::tls::served_tls(config) else {
		return AreaReport::single(Level::Warn, "no [tls] certificate is configured");
	};
	let path = &served.tls.cert_file;
	// Loading both files the way the server does finds an unreadable or
	// mismatched key, which the certificate alone does not show.
	let problem = crate::tls::acceptor(&served.tls).err();
	let unmounted = mounts::item(config);
	let leaf = match read_leaf(path) {
		Ok(leaf) => leaf,
		Err(error) => {
			let mut report = AreaReport::fail(match problem {
				Some(problem @ TlsError::Read { .. }) => {
					format!("cannot read the certificate files: {problem}")
				}
				_ => format!("cannot read the certificate {}: {error}", path.display()),
			});
			report.items.extend(unmounted);
			return report;
		}
	};
	let remaining = leaf.not_after - epoch(ctx.now);
	// The layout of the stack decides who renews the certificate: `mail`
	// does, or the certificates container does, and then only while it runs.
	let compose = crate::cli::init::compose_file_path(&config.data_dir);
	let layout = layout(ctx, &compose).await;
	// The traces of the last renewal, read once for both layouts: the item
	// that says the certificate is renewed and the item that reports the
	// container say the same thing about it.
	let renewal = certs::renewal(
		&config.data_dir,
		config
			.acme
			.as_ref()
			.map(|acme| u64::from(acme.renew_before_days)),
		u64::try_from(epoch(ctx.now)).unwrap_or(0),
	);
	let mut items = vec![
		expiry_item(remaining),
		names_item(&config.hostname, &leaf.names),
		renewal_item(
			config.acme.is_some(),
			remaining,
			match &layout {
				Layout::Split { upness } => Some(upness),
				Layout::Whole | Layout::Unreadable(_) => None,
			},
			renewal.as_ref(),
		),
	];
	if skips_tlsa(config) {
		// The configuration skips the DANE association: the record is not
		// published on purpose, so it is not a mismatch and nothing is owed.
		items.push(Item::new(
			"tlsa",
			Level::Ok,
			"skipped by configuration (the tlsa group)",
		));
	} else {
		items.extend(super::tls_tlsa::tlsa_item(&config.hostname, &leaf.chain, dns).await);
		items.extend(super::tls_tlsa::pending_item(
			&config.data_dir,
			&config.hostname,
			epoch(ctx.now),
		));
	}
	match &layout {
		Layout::Split { upness } => {
			items.push(certs::item(upness, renewal.as_ref(), remaining));
		}
		Layout::Whole => {
			if let Some(orphan) = orphan(ctx, &compose).await {
				items.push(orphan);
			}
		}
		Layout::Unreadable(error) => {
			items.push(Item::new("certs", Level::Fail, error.clone()));
		}
	}
	if let Some(problem) = problem {
		items.push(pair_item(&problem, &served.tls, ctx.now));
	}
	items.extend(unmounted);
	if config.acme.is_none()
		&& let Ok(reason) = crate::cli::regular::read::read_to_string(
			&crate::tls::watch::refusal_note(&config.data_dir),
		) {
		items.push(Item::new(
			"reload",
			Level::Warn,
			format!("the server keeps the previous certificate: {reason}"),
		));
	}
	items.push(key_exchange_item(
		config.tls_hybrid_key_exchange,
		CryptoProvider::get_default().map(|provider| &**provider),
	));
	// Reversed so the first item wins a tie: the expiry reads best first.
	let worst = items
		.iter()
		.rev()
		.max_by_key(|item| item.status)
		.expect("three items");
	let summary = match worst.status {
		Level::Ok => format!("{} {}", config.hostname, items[0].detail),
		_ => format!("{}: {}", config.hostname, worst.detail),
	};
	AreaReport::from_items(items, summary)
}

/// The item for a pair that does not load. A pair that reads but does not
/// hold together just after a write is a warning, so a renewal under way does
/// not fail a restart; it fails if it stays that way.
fn pair_item(problem: &TlsError, tls: &Tls, now: SystemTime) -> Item {
	let settling = !matches!(problem, TlsError::Read { .. })
		&& [&tls.cert_file, &tls.key_file].into_iter().any(|path| {
			std::fs::metadata(path)
				.and_then(|metadata| metadata.modified())
				.is_ok_and(|written| {
					// A write just after `now` was taken is as recent.
					now.duration_since(written)
						.unwrap_or_else(|ahead| ahead.duration())
						< SETTLING
				})
		});
	if settling {
		Item::new(
			"pair",
			Level::Warn,
			format!("{problem}; written less than a minute ago, so a renewal may be under way"),
		)
	} else {
		Item::new("pair", Level::Fail, problem.to_string())
	}
}

/// What the layout of the stack says about the renewal.
enum Layout {
	/// The certificates container renews the certificate: its state decides
	/// whether anything renews at all.
	Split { upness: Upness },
	/// `mail` renews the certificate and the compose file names no
	/// certificates container.
	Whole,
	/// The compose file cannot be read, so the layout is unknown.
	Unreadable(String),
}

/// What the compose file says runs, and the state of the certificates
/// container when it does.
async fn layout(ctx: &Ctx, compose: &std::path::Path) -> Layout {
	match crate::cli::stack::certs::runs_certs(compose) {
		Ok(true) => {
			let podup = ctx.podup.clone();
			let window = ctx.steady;
			let compose = compose.to_path_buf();
			let upness = ctx
				.blocking(move || {
					crate::cli::stack::certs::upness(&podup, &compose, "certs", window)
				})
				.await
				.unwrap_or_else(|error| {
					crate::cli::stack::certs::Upness::Unreadable(format!(
						"the podup task failed: {error}"
					))
				});
			Layout::Split { upness }
		}
		Ok(false) => Layout::Whole,
		Err(error) => Layout::Unreadable(error),
	}
}

/// The item for a certificates container the compose file does not name,
/// but that is running: it may still hold the DNS credential and the ACME
/// account key, and nothing else reports it.
async fn orphan(ctx: &Ctx, compose: &std::path::Path) -> Option<Item> {
	// A host install has no compose file and no container.
	if !compose.is_file() {
		return None;
	}
	let podup = ctx.podup.clone();
	let compose = compose.to_path_buf();
	let rows = ctx
		.blocking(move || {
			crate::cli::stack::started::ps_json_with(
				&podup,
				&compose,
				crate::cli::stack::started::PS_TIMEOUT,
			)
		})
		.await
		.ok()?
		.ok()?;
	let (state, _) = crate::cli::stack::certs::row(&rows, "certs").ok()??;
	if state != "running" {
		return None;
	}
	Some(certs::orphan_item())
}

/// Whether the configuration skips the TLSA record: the DANE association
/// belongs to the `tlsa` group, so a configuration that skips it publishes
/// none and owes none. The group is in the set while the operator has not
/// said the zone is signed.
fn skips_tlsa(config: &Config) -> bool {
	config
		.skip_set()
		.contains(crate::dns::skip::SkipGroup::Tlsa)
}

fn read_leaf(path: &std::path::Path) -> Result<Leaf, String> {
	let chain: Vec<Vec<u8>> = CertificateDer::pem_file_iter(path)
		.map_err(|error| error.to_string())?
		.map(|cert| cert.map(|cert| cert.as_ref().to_vec()))
		.collect::<Result<_, _>>()
		.map_err(|error| error.to_string())?;
	let der = chain.first().ok_or("no certificate in the file")?;
	let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der.as_ref())
		.map_err(|error| error.to_string())?;
	let names = cert
		.subject_alternative_name()
		.ok()
		.flatten()
		.map(|san| {
			san.value
				.general_names
				.iter()
				.filter_map(|name| match name {
					GeneralName::DNSName(dns) => Some((*dns).to_string()),
					_ => None,
				})
				.collect()
		})
		.unwrap_or_default();
	Ok(Leaf {
		not_after: cert.validity().not_after.timestamp(),
		names,
		chain: chain.clone(),
	})
}

fn plural(count: i64) -> String {
	format!("{count} day{}", if count == 1 { "" } else { "s" })
}

/// `remaining` is seconds until `notAfter`.
fn expiry_item(remaining: i64) -> Item {
	if remaining <= 0 {
		let days = -remaining / DAY;
		let detail = if days == 0 {
			"expired less than a day ago".to_string()
		} else {
			format!("expired {} ago", plural(days))
		};
		return Item::new("expiry", Level::Fail, detail);
	}
	let days = remaining / DAY;
	let level = if remaining < FAIL_DAYS * DAY {
		Level::Fail
	} else if remaining < WARN_DAYS * DAY {
		Level::Warn
	} else {
		Level::Ok
	};
	Item::new("expiry", level, format!("expires in {}", plural(days)))
}

/// Whether anything renews the certificate: ACME does; without it the
/// operator replaces the files, and a certificate close to expiry is worth a
/// warning of its own. In a split stack the certificates container is the
/// one that renews it, so the item names it and is not `ok` while it is
/// down. A renewal that failed, or a pair that was not renewed in time,
/// says so in either layout: the certificate is not renewed.
fn renewal_item(
	acme: bool,
	remaining: i64,
	upness: Option<&Upness>,
	renewal: Option<&certs::Renewal>,
) -> Item {
	if !acme {
		if remaining < UNRENEWED_WARN_DAYS * DAY {
			return Item::new(
				"renewal",
				Level::Warn,
				"expires soon and nothing renews it (no [acme]): replace cert_file and key_file; the server picks the new pair up within a minute",
			);
		}
		return Item::new(
			"renewal",
			Level::Ok,
			"not renewed automatically (no [acme]); replace the files before it expires",
		);
	}
	match upness {
		// The certificates container holds the renewal.
		Some(upness) => certs::split_renewal(upness, renewal, remaining),
		// `mail` holds the renewal.
		None => certs::whole_renewal(renewal, remaining),
	}
}

/// The key exchange in force: what the configuration asks for, against the
/// provider this process installed. A running server took its own when it
/// started.
fn key_exchange_item(configured: bool, provider: Option<&CryptoProvider>) -> Item {
	let offered = provider
		.and_then(|provider| provider.kx_groups.first())
		.is_some_and(|group| group.name() == NamedGroup::X25519MLKEM768);
	let detail = if !configured {
		"classical on listeners and delivery (tls_hybrid_key_exchange = false)"
	} else if offered {
		"X25519MLKEM768 offered first; classical groups for peers without it"
	} else {
		"classical only: the TLS provider in force does not offer X25519MLKEM768"
	};
	Item::new("key-exchange", Level::Ok, detail)
}

fn names_item(hostname: &str, names: &[String]) -> Item {
	if names.iter().any(|name| covers(name, hostname)) {
		Item::new("names", Level::Ok, format!("{hostname} is covered"))
	} else {
		Item::new(
			"names",
			Level::Fail,
			format!("{hostname} is not covered by: {}", names.join(", ")),
		)
	}
}

/// A resolver for when the system one cannot start: no TLSA is found, so
/// the comparison is skipped rather than failed.
struct NoDns;

type Lookup<'a, T> =
	std::pin::Pin<Box<dyn Future<Output = Result<T, crate::spf::DnsFailure>> + Send + 'a>>;

impl crate::spf::DnsLookup for NoDns {
	fn txt(&self, _name: &str) -> Lookup<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, _name: &str) -> Lookup<'_, Vec<std::net::IpAddr>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn mx(&self, _name: &str) -> Lookup<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

mod certs;
mod mounts;

#[cfg(test)]
mod tests;
