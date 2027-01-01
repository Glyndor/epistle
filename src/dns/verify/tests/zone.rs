//! A scripted zone that can publish exactly what a plan expects, and the
//! configuration whose plan holds every record type.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;

use super::super::plan::Wanted;
use crate::config::Config;
use crate::dns::names::mx_target;
use crate::dns::provider::{RecordKind, parse_srv};
use crate::dns::verify::Plan;
use crate::spf::{DnsFailure, DnsLookup, SrvRecord};

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

#[derive(Default)]
pub(super) struct Zone {
	pub(super) txt: HashMap<String, Vec<String>>,
	pub(super) mx: HashMap<String, Vec<String>>,
	pub(super) addresses: HashMap<String, Vec<IpAddr>>,
	pub(super) ptr: HashMap<IpAddr, Vec<String>>,
	pub(super) srv: HashMap<String, Vec<SrvRecord>>,
	/// `CNAME`, `CAA` and `TLSA` answers, keyed `TYPE name`.
	pub(super) values: HashMap<String, Vec<String>>,
	/// Every lookup fails.
	pub(super) fail: bool,
	/// The lookups of these names fail.
	pub(super) broken: Vec<String>,
}

impl Zone {
	/// The zone that publishes what `plan` expects.
	pub(super) fn published(plan: &Plan) -> Self {
		let mut zone = Zone::default();
		if let Some(host) = &plan.host {
			let ips: Vec<IpAddr> = [
				host.public_ipv4.map(IpAddr::V4),
				host.public_ipv6.map(IpAddr::V6),
			]
			.into_iter()
			.flatten()
			.collect();
			for ip in &ips {
				zone.ptr.insert(*ip, vec![host.hostname.clone()]);
			}
			zone.addresses.insert(host.hostname.clone(), ips);
			for wanted in &host.wanted {
				zone.add(wanted);
			}
		}
		for domain in &plan.domains {
			// The addresses the SPF record of the domain is evaluated for.
			let ips = [
				domain.public_ipv4.map(IpAddr::V4),
				domain.public_ipv6.map(IpAddr::V6),
			];
			zone.addresses
				.entry(domain.hostname.clone())
				.or_insert_with(|| ips.into_iter().flatten().collect());
			for wanted in &domain.wanted {
				zone.add(wanted);
			}
		}
		zone
	}

	fn add(&mut self, wanted: &Wanted) {
		let Some(expected) = &wanted.expected else {
			return;
		};
		let name = wanted.name.clone();
		match &wanted.record_type {
			RecordKind::Mx => self
				.mx
				.entry(name)
				.or_default()
				.push(mx_target(expected).unwrap_or_default()),
			RecordKind::Txt => self.txt.entry(name).or_default().push(expected.clone()),
			RecordKind::Srv => {
				if let Some((priority, weight, port, target)) = parse_srv(expected) {
					self.srv.entry(name).or_default().push(SrvRecord {
						priority,
						weight,
						port,
						target,
					});
				}
			}
			other => self
				.values
				.entry(format!("{} {name}", other.as_str()))
				.or_default()
				.push(expected.trim_end_matches('.').to_string()),
		}
	}

	/// Replace every answer by one that is not the expected value.
	pub(super) fn spoil(&mut self) {
		for hosts in self.mx.values_mut() {
			*hosts = vec!["other.example.net".to_string()];
		}
		for texts in self.txt.values_mut() {
			*texts = vec!["unrelated".to_string()];
		}
		for records in self.srv.values_mut() {
			for record in records {
				record.port += 1;
			}
		}
		for values in self.values.values_mut() {
			*values = vec!["other.example.net".to_string()];
		}
		for addresses in self.addresses.values_mut() {
			*addresses = vec![IpAddr::from([203, 0, 113, 99])];
		}
		for names in self.ptr.values_mut() {
			*names = vec!["other.example.net".to_string()];
		}
	}

	fn answer<T: Send + 'static>(&self, name: &str, value: T) -> Answer<'_, T> {
		let result = if self.fail || self.broken.iter().any(|broken| broken == name) {
			Err(DnsFailure::Temporary)
		} else {
			Ok(value)
		};
		Box::pin(async move { result })
	}
}

impl DnsLookup for Zone {
	fn txt(&self, name: &str) -> Answer<'_, Vec<String>> {
		self.answer(name, self.txt.get(name).cloned().unwrap_or_default())
	}
	fn mx(&self, name: &str) -> Answer<'_, Vec<String>> {
		self.answer(name, self.mx.get(name).cloned().unwrap_or_default())
	}
	fn addresses(&self, name: &str) -> Answer<'_, Vec<IpAddr>> {
		self.answer(name, self.addresses.get(name).cloned().unwrap_or_default())
	}
	fn ptr(&self, ip: IpAddr) -> Answer<'_, Vec<String>> {
		self.answer("", self.ptr.get(&ip).cloned().unwrap_or_default())
	}
	fn srv(&self, name: &str) -> Answer<'_, Vec<SrvRecord>> {
		self.answer(name, self.srv.get(name).cloned().unwrap_or_default())
	}
	fn values(&self, name: &str, kind: &RecordKind) -> Answer<'_, Vec<String>> {
		let key = format!("{} {name}", kind.as_str());
		self.answer(name, self.values.get(&key).cloned().unwrap_or_default())
	}
}

/// Write a certificate and its key at the given paths.
fn write_pair(cert: &Path, key: &Path) {
	std::fs::create_dir_all(cert.parent().expect("parent")).expect("directory");
	let certified =
		rcgen::generate_simple_self_signed(vec!["mail.example.org".to_string()]).expect("pair");
	std::fs::write(cert, certified.cert.pem()).expect("cert");
	std::fs::write(key, certified.signing_key.serialize_pem()).expect("key");
}

/// A server with every kind of record: a DKIM key, an issued certificate in a
/// signed zone, a known CA, listeners that have locators, and a supplied
/// TXT. `extra` is a top-level line, the role of the domain.
pub(super) fn config(dir: &Path, extra: &str) -> Config {
	let (pem, _) = crate::dkim::generate_key().expect("key");
	let dkim = dir.join("dkim.pem");
	std::fs::write(&dkim, pem).expect("write key");
	let cert = dir.join("keys/cert.pem");
	let key = dir.join("keys/key.pem");
	write_pair(&cert, &key);
	write_pair(
		&crate::acme::renew::cert_path(dir),
		&crate::acme::renew::key_path(dir),
	);
	config_with_key(dir, extra, &dkim)
}

/// [`config`] with the DKIM key read from `dkim`.
pub(super) fn config_with_key(dir: &Path, extra: &str, dkim: &Path) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {dir:?}\ndomains = ['example.org']\n\
		 public_ipv4 = '192.0.2.1'\npublic_ipv6 = '2001:db8::1'\n{extra}\
		 [dkim]\nselector = 'ed1'\nkey_file = {dkim:?}\n\
		 [tls]\ncert_file = {:?}\nkey_file = {:?}\n\
		 [acme]\ndirectory_url = 'https://acme-v02.api.letsencrypt.org/directory'\n\
		 domains = ['mail.example.org']\n\
		 [dns_publish]\ndane = true\n\
		 [[dns_publish.extra_txt]]\nname = 'example.org'\nvalue = 'site-verification=abc'\n\
		 [[listeners]]\nkind = 'imaps'\n[[listeners]]\nkind = 'autoconfig'\n",
		dir.join("keys/cert.pem"),
		dir.join("keys/key.pem"),
	))
	.expect("config")
}
