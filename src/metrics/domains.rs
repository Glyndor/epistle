//! The `domain` label of the message counters, for hosted domains only, when
//! `[metrics] domain_labels` is on.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use super::Metrics;
use super::render::{Family, Sample};
use crate::config::Config;

/// A counter that carries the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Counted {
	Accepted,
	Relayed,
	Deferred,
	Bounced,
}

impl Counted {
	const ALL: [Counted; 4] = [
		Counted::Accepted,
		Counted::Relayed,
		Counted::Deferred,
		Counted::Bounced,
	];

	/// The name of its family.
	fn family(self) -> &'static str {
		match self {
			Counted::Accepted => "mail_messages_accepted_total",
			Counted::Relayed => "mail_relayed_total",
			Counted::Deferred => "mail_deferred_total",
			Counted::Bounced => "mail_bounced_total",
		}
	}
}

/// The hosted names and the counts, under one lock, so that a message is
/// counted under a domain only while that domain is hosted.
#[derive(Debug, Default)]
struct State {
	/// Every hosted name, domains and their aliases, to the domain it is
	/// counted as, all in lowercase.
	hosted: HashMap<String, String>,
	counts: BTreeMap<(Counted, String), u64>,
}

/// The hosted domains and what was counted for each.
#[derive(Debug, Default)]
pub(super) struct Domains {
	state: Mutex<State>,
}

impl Domains {
	fn follow(&self, config: &Config) {
		let mut hosted: HashMap<String, String> = config
			.domains
			.iter()
			.map(|domain| {
				let domain = domain.to_ascii_lowercase();
				(domain.clone(), domain)
			})
			.collect();
		for (alias, target) in &config.domain_aliases {
			if let Some(domain) = hosted.get(&target.to_ascii_lowercase()).cloned() {
				hosted.entry(alias.to_ascii_lowercase()).or_insert(domain);
			}
		}
		let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
		state.hosted = hosted;
		let State { hosted, counts } = &mut *state;
		// A domain that left is not a label any more: what it had counted
		// stays in the sample without one.
		counts.retain(|(_, domain), _| hosted.contains_key(domain));
	}
}

impl Metrics {
	/// Label the message counters with the hosted domains of `config`. Called
	/// at start and after every reload, and only when the label is asked for.
	pub(crate) fn label_domains(&self, config: &Config) {
		self.domains.get_or_init(Domains::default).follow(config);
	}

	/// Count one message in `counted` under the first of `names` that is a
	/// hosted name, when there is one. The name is resolved and the count is
	/// taken under one lock, so a reload that removes the domain cannot leave
	/// its label behind.
	pub(crate) fn count_under<'a>(
		&self,
		counted: Counted,
		names: impl IntoIterator<Item = &'a str>,
	) {
		let Some(domains) = self.domains.get() else {
			self.total(counted).fetch_add(1, Ordering::Relaxed);
			return;
		};
		let mut state = domains.state.lock().unwrap_or_else(PoisonError::into_inner);
		// The total and the domain move under one lock, so a reader never sees
		// the sample without a label go down.
		self.total(counted).fetch_add(1, Ordering::Relaxed);
		let domain = names
			.into_iter()
			.find_map(|name| state.hosted.get(&name.to_ascii_lowercase()).cloned());
		if let Some(domain) = domain {
			*state.counts.entry((counted, domain)).or_insert(0) += 1;
		}
	}

	fn total(&self, counted: Counted) -> &AtomicU64 {
		match counted {
			Counted::Accepted => &self.accepted,
			Counted::Relayed => &self.relayed,
			Counted::Deferred => &self.deferred,
			Counted::Bounced => &self.bounced,
		}
	}

	/// Split the labelled families: one sample per domain and one without a
	/// label for everything else, so the sum of a family is the counter.
	pub(super) fn split_by_domain(&self, families: &mut [Family]) {
		let Some(domains) = self.domains.get() else {
			return;
		};
		let state = domains.state.lock().unwrap_or_else(PoisonError::into_inner);
		for counted in Counted::ALL {
			let Some(family) = families
				.iter_mut()
				.find(|family| family.name() == counted.family())
			else {
				continue;
			};
			let mut labelled = 0u64;
			let mut samples: Vec<Sample> = state
				.counts
				.iter()
				.filter(|((of, _), _)| *of == counted)
				.map(|((_, domain), count)| {
					labelled = labelled.saturating_add(*count);
					Sample::new(BTreeMap::from([("domain", domain.clone())]), *count)
				})
				.collect();
			let total = self.total(counted).load(Ordering::Relaxed);
			samples.insert(0, Sample::plain(total.saturating_sub(labelled)));
			family.set_samples(samples);
		}
	}
}
