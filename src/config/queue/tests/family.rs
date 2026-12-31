//! `[queue] address_family`: its values, and what `dns-records` says of a
//! family that is switched off.

use super::*;
use crate::config::Config;

fn config(extra: &str) -> Config {
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/mail'\n\
		 domains = ['example.org']\npublic_ipv4 = '192.0.2.1'\n\
		 public_ipv6 = '2001:db8::1'\n{extra}"
	))
	.expect("config")
}

#[test]
fn every_value_is_read_and_the_default_is_both_families() {
	assert_eq!(Queue::default().address_family, AddressFamily::Any);
	for (text, family) in [
		("any", AddressFamily::Any),
		("prefer-ipv4", AddressFamily::PreferIpv4),
		("prefer-ipv6", AddressFamily::PreferIpv6),
		("ipv4-only", AddressFamily::Ipv4Only),
		("ipv6-only", AddressFamily::Ipv6Only),
	] {
		let queue: Queue = toml::from_str(&format!("address_family = '{text}'")).expect("a family");
		assert_eq!(queue.address_family, family);
	}
	assert!(toml::from_str::<Queue>("address_family = 'ipv5-only'").is_err());
}

#[test]
fn a_family_switched_off_that_spf_still_authorizes_is_named() {
	for (family, address) in [("ipv4-only", "2001:db8::1"), ("ipv6-only", "192.0.2.1")] {
		let config = config(&format!("[queue]\naddress_family = '{family}'"));
		let warnings = config.address_family_warnings();
		assert_eq!(warnings.len(), 1, "{family}: {warnings:?}");
		assert!(warnings[0].contains(address), "{warnings:?}");
		assert!(warnings[0].contains("SPF"), "{warnings:?}");
	}
	for family in ["any", "prefer-ipv4", "prefer-ipv6"] {
		let config = config(&format!("[queue]\naddress_family = '{family}'"));
		assert!(config.address_family_warnings().is_empty(), "{family}");
	}
}
