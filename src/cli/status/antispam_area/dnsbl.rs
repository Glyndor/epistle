//! The DNS blocklists as the running server last probed them, read from the
//! state it keeps. Lists are named by their public label only.

use super::super::report::{Item, Level};
use crate::config::Config;
use crate::dnsbl::health::{self, State, Target};
use crate::dnsbl::public_label;

/// What the area adds about the blocklists: one item per zone that failed its
/// last probe, and the words the summary takes when one of them is a warning.
pub(super) fn items(config: &Config) -> (Vec<Item>, Option<String>) {
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	items_at(config, now)
}

fn items_at(config: &Config, now: u64) -> (Vec<Item>, Option<String>) {
	let targets = health::probed(config);
	if !config.dnsbl_health.enabled || targets.is_empty() {
		return (Vec::new(), None);
	}
	let state = match health::load(&config.data_dir) {
		Ok(Some(state)) => state,
		Ok(None) => {
			let item = Item::new(
				"dnsbl",
				Level::Ok,
				"not probed yet; the running server probes the lists periodically",
			);
			return (vec![item], None);
		}
		Err(error) => {
			let item = Item::new(
				"dnsbl",
				Level::Warn,
				format!("the state of the probe cannot be read: {error}"),
			);
			return (vec![item], Some("DNS blocklist state unreadable".into()));
		}
	};
	findings(config, &state, &targets, now)
}

fn findings(
	config: &Config,
	state: &State,
	targets: &[Target],
	now: u64,
) -> (Vec<Item>, Option<String>) {
	let mut items = Vec::new();
	let mut notes = Vec::new();
	if state.resolver_suspected {
		items.push(Item::new(
			"dnsbl",
			Level::Warn,
			"every probe failed at once: check the resolver; nothing is paused for it",
		));
		notes.push("every DNS blocklist probe failed".to_string());
	}
	let stale_after = config.dnsbl_health.period_secs.saturating_mul(3);
	let mut stale = false;
	for zone in &state.zones {
		if !targets
			.iter()
			.any(|target| target.zone == zone.zone && target.test == zone.test)
		{
			continue;
		}
		stale |= now.saturating_sub(zone.checked_at) > stale_after;
		if zone.state == health::Verdict::Ok && !zone.paused {
			continue;
		}
		let label = public_label(&zone.zone);
		let paused = if zone.paused { "paused" } else { "not paused" };
		items.push(Item::new(
			format!("dnsbl {label} ({})", zone.test.as_str()),
			Level::Warn,
			format!("{paused}; last probe: {}", zone.state.as_str()),
		));
		notes.push(if zone.paused {
			format!("DNS blocklist paused: {label}")
		} else {
			format!("DNS blocklist failing: {label}")
		});
	}
	if stale {
		items.push(Item::new(
			"dnsbl",
			Level::Warn,
			"the last probe is old; is the server running?",
		));
		notes.push("DNS blocklist probe is old".to_string());
	}
	if items.is_empty() {
		items.push(Item::new(
			"dnsbl",
			Level::Ok,
			"every probed list answers its test entries",
		));
	}
	let note = (!notes.is_empty()).then(|| notes.join("; "));
	(items, note)
}
