//! The periodic probe of the configured DNS blocklists: it keeps the paused
//! set the screens read, and tells of every pause and return.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::cli::serve::ServeRole;
use crate::config::Config;
use crate::dnsbl::Dnsbl;
use crate::dnsbl::health::{self, Change, Paused, State, Target, Verdict};
use crate::metrics::Metrics;
use crate::spf::{DnsLookup, SystemDns};
use crate::webhook::{Webhook, WebhookEvent};

/// How long the stop of the server waits for the state still to be saved.
const SAVE_STOP_DEADLINE: Duration = Duration::from_secs(5);

/// The probe and the task that saves its state, once started.
pub(in crate::cli::serve) struct RunningChecks {
	probe: JoinHandle<()>,
	writer: JoinHandle<()>,
}

impl RunningChecks {
	/// Stop the probe, then let the writer save the newest state, waiting
	/// at most [`SAVE_STOP_DEADLINE`].
	pub(in crate::cli::serve) async fn stop(self) {
		self.probe.abort();
		let _ = self.probe.await;
		let mut writer = self.writer;
		if tokio::time::timeout(SAVE_STOP_DEADLINE, &mut writer)
			.await
			.is_err()
		{
			writer.abort();
			tracing::warn!(
				"DNS blocklist state still being saved after {}s; shutting down without it",
				SAVE_STOP_DEADLINE.as_secs()
			);
		}
	}
}

/// The blocklist checker of the SMTP listeners, which leaves out what
/// `paused` names.
pub(in crate::cli::serve) fn screens(config: &Config, paused: &Paused) -> Dnsbl {
	Dnsbl::new(config.dnsbl_zones.clone())
		.with_domain_zones(config.dnsbl_domain_zones.clone())
		.with_url_zones(config.dnsbl_url_zones.clone())
		.with_paused(paused.clone())
}

/// The blocklist checks of a process. `new` runs before the privileges are
/// dropped and builds the paused set the screens read; `start` spawns the
/// probe after the drop.
pub(in crate::cli::serve) struct DnsblChecks {
	paused: Paused,
	probe: Option<Probe>,
}

/// How a round saves the state: production writes the state file, a test may
/// hold the write.
type Save = Arc<dyn Fn(&State) -> std::io::Result<()> + Send + Sync>;

/// What the probe needs, all of it read before the drop.
struct Probe {
	targets: Vec<Target>,
	state: State,
	resolver: SystemDns,
	sinks: Sinks,
	save: Save,
	period: Duration,
}

/// Where the outcome of a round goes.
struct Sinks {
	pause: bool,
	data_dir: PathBuf,
	paused: Paused,
	metrics: Arc<Metrics>,
	webhook: Option<Arc<Webhook>>,
}

impl DnsblChecks {
	/// Prepare the checks for a process of `role`. What an earlier run paused is
	/// in the set before this returns. Nothing is spawned here.
	pub(in crate::cli::serve) fn new(
		config: &Config,
		role: ServeRole,
		metrics: &Arc<Metrics>,
		webhook: Option<&Arc<Webhook>>,
	) -> Self {
		let paused = Paused::default();
		if role == ServeRole::Certs {
			return Self {
				paused,
				probe: None,
			};
		}
		let sinks = Sinks {
			pause: config.dnsbl_health.pause,
			data_dir: config.data_dir.clone(),
			paused: paused.clone(),
			metrics: Arc::clone(metrics),
			webhook: webhook.map(Arc::clone),
		};
		Self {
			paused,
			probe: prepare_probe(config, sinks),
		}
	}

	/// The paused set the screens read.
	pub(in crate::cli::serve) fn paused(&self) -> Paused {
		self.paused.clone()
	}

	/// Spawn the probe. Called after the drop.
	pub(in crate::cli::serve) fn start(self) -> Option<RunningChecks> {
		self.probe.map(spawn_probe)
	}
}

fn prepare_probe(config: &Config, sinks: Sinks) -> Option<Probe> {
	if !config.dnsbl_health.enabled {
		return None;
	}
	let targets = health::probed(config);
	if targets.is_empty() {
		return None;
	}
	let state = restore(&sinks, &targets);
	let resolver = match SystemDns::uncached_from_system() {
		Ok(resolver) => resolver,
		Err(error) => {
			tracing::warn!(%error, "DNS blocklist probe cannot start: no system resolver");
			return None;
		}
	};
	let period = Duration::from_secs(config.dnsbl_health.period_secs);
	Some(Probe {
		targets,
		state,
		resolver,
		save: production_save(sinks.data_dir.clone()),
		sinks,
		period,
	})
}

/// The save of a round in production: the state file under `data_dir`.
fn production_save(data_dir: PathBuf) -> Save {
	Arc::new(move |state: &State| health::save(&data_dir, state))
}

fn spawn_probe(probe: Probe) -> RunningChecks {
	let Probe {
		targets,
		mut state,
		resolver,
		sinks,
		save,
		period,
	} = probe;
	let (writer, writer_task) = spawn_writer(save);
	let probe = tokio::spawn(async move {
		let mut ticker = tokio::time::interval(period);
		ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
		loop {
			ticker.tick().await;
			round(&targets, &resolver, &mut state, &sinks, &writer).await;
		}
	});
	RunningChecks {
		probe,
		writer: writer_task,
	}
}

/// Start the one task that saves the state, so a slow disk never holds up a
/// round. Saves never overlap, and while one runs only the newest state waits
/// for it. The task ends once the sender is dropped and that state is saved.
///
/// Each save has a thread of its own: the runtime waits for its blocking pool
/// when it shuts down, and a disk that never answers must not hold the exit.
fn spawn_writer(save: Save) -> (watch::Sender<State>, JoinHandle<()>) {
	let (sender, mut states) = watch::channel(State::default());
	let writer = tokio::spawn(async move {
		while states.changed().await.is_ok() {
			let state = states.borrow_and_update().clone();
			let save = Arc::clone(&save);
			let (done, result) = tokio::sync::oneshot::channel();
			let thread = std::thread::Builder::new()
				.name("dnsbl-state".into())
				.spawn(move || done.send((*save)(&state)));
			if let Err(error) = thread {
				tracing::warn!(%error, "cannot start the DNS blocklist state save");
				continue;
			}
			match result.await {
				Ok(Ok(())) => {}
				Ok(Err(error)) => tracing::warn!(%error, "cannot save the DNS blocklist state"),
				Err(error) => tracing::warn!(%error, "the DNS blocklist state save failed"),
			}
		}
	});
	(sender, writer)
}

/// The saved state, limited to the zones probed now, with its pauses in force.
fn restore(sinks: &Sinks, targets: &[Target]) -> State {
	let mut state = match health::load(&sinks.data_dir) {
		Ok(state) => state.unwrap_or_default(),
		Err(error) => {
			tracing::warn!(%error, "cannot read the DNS blocklist state; starting with no zone paused");
			State::default()
		}
	};
	state.restrict(targets, sinks.pause);
	sinks.paused.replace(state.paused());
	state
}

/// Probe every zone once and act on what changed. The log and the webhook
/// name each list by its public label, never by its key.
async fn round(
	targets: &[Target],
	resolver: &dyn DnsLookup,
	state: &mut State,
	sinks: &Sinks,
	writer: &watch::Sender<State>,
) {
	let mut verdicts = Vec::with_capacity(targets.len());
	let probes = health::probe_all(targets, resolver).await;
	for (target, probe) in targets.iter().zip(probes) {
		let verdict = probe.verdict;
		if verdict != Verdict::Ok {
			tracing::warn!(
				zone = %crate::dnsbl::public_label(&target.zone),
				test = target.test.as_str(),
				state = verdict.as_str(),
				"DNS blocklist failed its probe"
			);
		}
		verdicts.push((target.clone(), verdict));
	}
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	let changes = state.apply(&verdicts, sinks.pause, now);
	if state.resolver_suspected {
		tracing::warn!(
			"every DNS blocklist failed its probe at once; check the resolver. No zone is paused for it"
		);
	}
	sinks.paused.replace(state.paused());
	writer.send_replace(state.clone());
	for change in changes {
		announce(&change, sinks);
	}
}

fn announce(change: &Change, sinks: &Sinks) {
	if change.paused {
		tracing::warn!(
			zone = %crate::dnsbl::public_label(&change.zone),
			state = change.state.as_str(),
			"DNS blocklist paused"
		);
		sinks.metrics.dnsbl_zone_paused();
	} else {
		tracing::info!(
			zone = %crate::dnsbl::public_label(&change.zone),
			"DNS blocklist resumed"
		);
	}
	if let Some(webhook) = &sinks.webhook {
		let webhook = Arc::clone(webhook);
		let event = event(change);
		tokio::spawn(async move { webhook.notify(&event).await });
	}
}

/// The webhook event of `change`, which names the list by its public label.
fn event(change: &Change) -> WebhookEvent {
	let zone = crate::dnsbl::public_label(&change.zone);
	let list = change.test.as_str().to_string();
	if change.paused {
		WebhookEvent::DnsblZonePaused {
			zone,
			list,
			state: change.state.as_str().to_string(),
		}
	} else {
		WebhookEvent::DnsblZoneResumed { zone, list }
	}
}

#[cfg(test)]
mod tests;
