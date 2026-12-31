use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::dnsbl::health::{Paused, Test};
use crate::dnsbl::own::{self, Check, State, Status};
use crate::metrics::Metrics;
use crate::spf::{DnsLookup, SystemDns};

pub(in crate::cli::serve) fn spawn_own_ip_blocklist(
	config: &Config,
	metrics: Arc<Metrics>,
	paused: Paused,
) {
	if !config.own_ip_blocklist.enabled {
		return;
	}
	let zones = config.own_ip_blocklist_zones();
	if zones.is_empty() {
		return;
	}
	let addresses = public_addresses(config);
	if addresses.is_empty() {
		return;
	}
	let resolver = match SystemDns::uncached_from_system() {
		Ok(resolver) => resolver,
		Err(error) => {
			tracing::warn!(%error, "own IP blocklist check cannot start: no system resolver");
			let data_dir = config.data_dir.clone();
			tokio::task::spawn_blocking(move || record_unknown(&data_dir, &addresses));
			return;
		}
	};
	let data_dir = config.data_dir.clone();
	let period = Duration::from_secs(config.own_ip_blocklist.period_secs);
	tokio::spawn(async move {
		let dir = data_dir.clone();
		let mut state = tokio::task::spawn_blocking(move || load_state(&dir))
			.await
			.unwrap_or_default();
		state.retain_addresses(&addresses);
		let mut ticker = tokio::time::interval(period);
		ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
		loop {
			ticker.tick().await;
			round(
				&addresses, &zones, &resolver, &mut state, &metrics, &data_dir, &paused,
			)
			.await;
		}
	});
}

/// One pass over every address: look it up, remember the answer, count each
/// new listing once and drop the detail of one that is gone.
pub(super) async fn round(
	addresses: &[IpAddr],
	zones: &[String],
	resolver: &dyn DnsLookup,
	state: &mut State,
	metrics: &Metrics,
	data_dir: &std::path::Path,
	paused: &Paused,
) {
	let checked_at = unix_now();
	let mut new_listings = Vec::new();
	for address in addresses {
		let check = check_unpaused(*address, zones, resolver, paused, checked_at).await;
		match &check.status {
			Status::Unknown => tracing::warn!(
				%address,
				"own IP blocklist lookup failed or timed out; the address is unknown"
			),
			Status::Listed { zone } => tracing::warn!(
				%address,
				%zone,
				"server's own public address is listed in a DNS blocklist"
			),
			Status::NotListed => {}
		}
		if let Some(listing) = state.apply(check) {
			new_listings.push(listing);
		}
	}
	// The write syncs to disk, so it runs off the async workers.
	let saved = state.clone();
	let dir = data_dir.to_path_buf();
	match tokio::task::spawn_blocking(move || own::save(&dir, &saved)).await {
		Ok(Ok(())) => {}
		Ok(Err(error)) => tracing::warn!(%error, "cannot save the own IP blocklist state"),
		Err(error) => tracing::warn!(%error, "the own IP blocklist state task failed"),
	}
	for listing in new_listings {
		metrics.own_ip_blocklisted(listing);
	}
	for address in addresses {
		if state.listing(*address).is_none() {
			metrics.clear_own_ip_listing(*address);
		}
	}
}

/// Look `address` up in the zones that are not paused. The pause is read before
/// each query and again on its answer, which is discarded if the zone was
/// paused meanwhile. A listing wins; otherwise a zone that was left out or
/// failed makes the address unknown, never clean.
async fn check_unpaused(
	address: IpAddr,
	zones: &[String],
	resolver: &dyn DnsLookup,
	paused: &Paused,
	checked_at: u64,
) -> Check {
	let mut complete = true;
	for zone in zones {
		if paused.contains(Test::Ip, zone) {
			complete = false;
			continue;
		}
		let one = std::slice::from_ref(zone);
		let check = own::check_address(address, one, resolver, checked_at).await;
		if paused.contains(Test::Ip, zone) {
			complete = false;
			continue;
		}
		match check.status {
			Status::Listed { .. } => return check,
			Status::Unknown => complete = false,
			Status::NotListed => {}
		}
	}
	Check {
		address,
		status: if complete {
			Status::NotListed
		} else {
			Status::Unknown
		},
		delist_url: None,
		checked_at,
	}
}

fn public_addresses(config: &Config) -> Vec<IpAddr> {
	let mut addresses = Vec::with_capacity(2);
	if let Some(address) = config.public_ipv4 {
		addresses.push(IpAddr::V4(address));
	}
	if let Some(address) = config.public_ipv6 {
		addresses.push(IpAddr::V6(address));
	}
	addresses
}

fn load_state(data_dir: &std::path::Path) -> State {
	match own::load(data_dir) {
		Ok(Some(state)) => state,
		Ok(None) => State::default(),
		Err(error) => {
			tracing::warn!(%error, "cannot read the own IP blocklist state; starting with no remembered listing");
			State::default()
		}
	}
}

fn record_unknown(data_dir: &std::path::Path, addresses: &[IpAddr]) {
	let mut state = load_state(data_dir);
	let checked_at = unix_now();
	for address in addresses {
		state.apply(Check {
			address: *address,
			status: Status::Unknown,
			delist_url: None,
			checked_at,
		});
	}
	if let Err(error) = own::save(data_dir, &state) {
		tracing::warn!(%error, "cannot save the own IP blocklist state");
	}
}

fn unix_now() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|elapsed| elapsed.as_secs())
		.unwrap_or(0)
}

#[cfg(test)]
mod tests;
