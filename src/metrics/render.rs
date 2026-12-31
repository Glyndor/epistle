//! The Prometheus text rendering of [`Metrics`], kept apart from the
//! counters themselves so the list of what is counted stays readable.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Number;

use super::{ACCEPT_FAILED, Metrics, REASONS, histogram, sessions};

/// One metric with its samples.
pub(super) struct Family {
	name: &'static str,
	kind: &'static str,
	help: &'static str,
	samples: Vec<Sample>,
}

impl Family {
	pub(super) fn counter(name: &'static str, help: &'static str, samples: Vec<Sample>) -> Self {
		Self::of("counter", name, help, samples)
	}

	pub(super) fn gauge(name: &'static str, help: &'static str, samples: Vec<Sample>) -> Self {
		Self::of("gauge", name, help, samples)
	}

	pub(super) fn histogram(name: &'static str, help: &'static str, samples: Vec<Sample>) -> Self {
		Self::of("histogram", name, help, samples)
	}

	fn of(
		kind: &'static str,
		name: &'static str,
		help: &'static str,
		samples: Vec<Sample>,
	) -> Self {
		Self {
			name,
			kind,
			help,
			samples,
		}
	}

	pub(super) fn name(&self) -> &'static str {
		self.name
	}

	pub(super) fn set_samples(&mut self, samples: Vec<Sample>) {
		self.samples = samples;
	}
}

/// One value of a metric, with the labels that tell it from its siblings.
pub(super) struct Sample {
	/// What follows the name of the metric in the series of a histogram
	/// (`_bucket`, `_sum`, `_count`); empty for every other metric.
	suffix: &'static str,
	labels: BTreeMap<&'static str, String>,
	value: Number,
}

impl Sample {
	/// A value with its labels.
	pub(super) fn new(labels: BTreeMap<&'static str, String>, value: u64) -> Self {
		Self::series("", labels, value.into())
	}

	/// A value without labels.
	pub(super) fn plain(value: u64) -> Self {
		Self::new(BTreeMap::new(), value)
	}

	/// One series of a histogram.
	pub(super) fn series(
		suffix: &'static str,
		labels: BTreeMap<&'static str, String>,
		value: Number,
	) -> Self {
		Self {
			suffix,
			labels,
			value,
		}
	}
}

/// A counter that is one value without labels.
fn single(name: &'static str, help: &'static str, counter: &AtomicU64) -> Family {
	let value = counter.load(Ordering::Relaxed);
	Family::counter(name, help, vec![Sample::plain(value)])
}

/// Append `families` in the Prometheus text format.
fn write(out: &mut String, families: Vec<Family>) {
	for Family {
		name,
		kind,
		help,
		samples,
	} in families
	{
		out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
		for Sample {
			suffix,
			labels,
			value,
		} in samples
		{
			let labels: Vec<String> = labels
				.iter()
				.map(|(label, text)| format!("{label}=\"{}\"", escape(text)))
				.collect();
			if labels.is_empty() {
				out.push_str(&format!("{name}{suffix} {value}\n"));
			} else {
				let labels = labels.join(",");
				out.push_str(&format!("{name}{suffix}{{{labels}}} {value}\n"));
			}
		}
	}
}

/// A label value in the Prometheus text format: backslash, quote and line
/// feed escaped.
fn escape(value: &str) -> String {
	value
		.replace('\\', "\\\\")
		.replace('"', "\\\"")
		.replace('\n', "\\n")
}

impl Metrics {
	/// Render all metrics in Prometheus text exposition format.
	pub fn render(&self) -> String {
		let mut out = String::new();
		let mut counters = self.counter_families();
		self.split_by_domain(&mut counters);
		write(&mut out, counters);
		self.render_fbl(&mut out);
		let mut measured = Vec::from(sessions::families());
		measured.push(Family::histogram(
			"mail_delivery_duration_seconds",
			"From a message queued to the delivery of one of its recipients.",
			self.delivery
				.samples(&histogram::DELIVERY, &BTreeMap::new()),
		));
		measured.extend(self.started.families());
		measured.push(Family::gauge(
			"epistle_search_messages",
			"Records written to the full-text search indexes since the process started.",
			vec![Sample::plain(crate::search::written())],
		));
		measured.extend(self.host_families());
		write(&mut out, measured);
		out
	}

	/// The counters this value holds, but for the feedback loop's.
	fn counter_families(&self) -> Vec<Family> {
		let rejected = REASONS
			.into_iter()
			.map(|reason| {
				let labels = BTreeMap::from([("reason", reason.label().to_string())]);
				Sample::new(labels, self.counter(reason).load(Ordering::Relaxed))
			})
			.collect();
		let mut families = vec![
			single(
				"mail_connections_total",
				"Accepted SMTP connections.",
				&self.connections,
			),
			single(
				"mail_messages_accepted_total",
				"Delivered inbound messages.",
				&self.accepted,
			),
			single(
				"mail_messages_quarantined_total",
				"Messages filed to Rejects.",
				&self.quarantined,
			),
			Family::counter(
				"mail_messages_rejected_total",
				"Rejected inbound messages by reason.",
				rejected,
			),
			single(
				"mail_connections_abuse_dropped_total",
				"Connections dropped for too many errors.",
				&self.abuse_dropped,
			),
		];

		for (name, help, counter) in [
			(
				"mail_sieve_rejected_total",
				"Messages refused by a Sieve reject.",
				&self.sieve_rejected,
			),
			(
				"mail_sieve_inspection_truncated_total",
				"Messages a Sieve test could not look at whole (body past 1 MiB, more headers than a lookup visits).",
				&self.sieve_inspection_truncated,
			),
			(
				"mail_vacation_sent_total",
				"Sieve vacation autoresponses sent.",
				&self.vacation_sent,
			),
			(
				"mail_forwarded_total",
				"Messages forwarded by a Sieve redirect.",
				&self.forwarded,
			),
			(
				"mail_relayed_total",
				"Messages relayed to remote servers.",
				&self.relayed,
			),
			(
				"mail_deferred_total",
				"Outbound deliveries deferred for retry.",
				&self.deferred,
			),
			(
				"mail_bounced_total",
				"Outbound messages permanently bounced.",
				&self.bounced,
			),
			(
				"mail_outbound_policy_rejected_total",
				"Outbound recipients refused on policy grounds (5.7.x): check the sending reputation.",
				&self.outbound_policy_rejected,
			),
			(
				"mail_webhook_sent_total",
				"Webhook events delivered successfully.",
				&self.webhook_sent,
			),
			(
				"mail_webhook_failed_total",
				"Webhook events that failed to deliver.",
				&self.webhook_failed,
			),
			(
				"mail_scanner_clamd_failed_total",
				"Clamd scan failures that accepted the message.",
				&self.scanner_clamd_failed,
			),
			(
				"mail_scanner_clamd_skipped_total",
				"Messages skipped because they exceeded the clamd byte limit.",
				&self.scanner_clamd_skipped,
			),
			(
				"mail_outbound_virus_total",
				"Submissions by local accounts that the antivirus refused.",
				&self.outbound_virus,
			),
			(
				"mail_database_unavailable_total",
				"Startups that could not reach the database and ran without the antispam engine.",
				&self.database_unavailable,
			),
			(
				"mail_clock_drift_exceeded_total",
				"Startups whose clock-drift probe observed a wall-clock jump past the TOTP acceptance window.",
				&self.clock_drift_exceeded,
			),
			(
				"mail_auth_login_succeeded_total",
				"Password-based authentication attempts that resolved an account.",
				&self.auth_login_succeeded,
			),
			(
				"mail_auth_login_failed_total",
				"Password-based authentication attempts that were rejected.",
				&self.auth_login_failed,
			),
			(
				"mail_auth_hash_gate_rejected_total",
				"Password sign-ins turned away with a temporary failure because too many password checks were already waiting.",
				&self.auth_hash_gate_rejected,
			),
			(
				"mail_dmarc_reports_ingested_total",
				"DMARC aggregate reports successfully ingested from a receiver.",
				&self.dmarc_reports_ingested,
			),
			(
				"mail_dmarc_report_rows_failing_total",
				"DMARC report rows whose disposition was quarantine/reject or whose SPF and DKIM both failed.",
				&self.dmarc_report_rows_failing,
			),
			(
				"mail_tlsrpt_reports_ingested_total",
				"TLS-RPT reports successfully ingested from a receiver.",
				&self.tlsrpt_reports_ingested,
			),
			(
				"mail_tlsrpt_failed_sessions_total",
				"Outbound TLS sessions the receivers reported as failed across ingested TLS-RPT reports.",
				&self.tlsrpt_failed_sessions,
			),
			(
				"mail_reports_dropped_total",
				"Inbound DMARC or TLS-RPT reports dropped for being too large, malformed, or using an unsupported encoding.",
				&self.reports_dropped,
			),
			(
				"mail_mta_sts_connections_dropped_total",
				"Public MTA-STS HTTPS connections dropped before the TLS handshake because the listener's concurrency cap was full.",
				&self.mta_sts_connections_dropped,
			),
			(
				"mail_warmup_held_total",
				"IP warm-up days that went badly for a receiver group; its cap held.",
				&self.warmup_held,
			),
			(
				"mail_warmup_backoff_total",
				"IP warm-up days that went very badly for a receiver group, or raises that did not hold; its cap went back.",
				&self.warmup_backoff,
			),
			(
				"mail_own_ip_blocklisted_total",
				"New DNS blocklist listings found for the server's own public addresses.",
				&self.own_ip_blocklisted,
			),
			(
				"mail_dnsbl_zone_paused_total",
				"DNS blocklists paused because they failed their probes.",
				&self.dnsbl_zone_paused,
			),
			(
				"mail_accept_failed_total",
				"Failed accepts on any listener (out of descriptors, aborted connections); the listener keeps running.",
				&ACCEPT_FAILED,
			),
			(
				"mail_llm_consulted_total",
				"Messages sent to the LLM antispam hook (uncertain band only).",
				&self.llm_consulted,
			),
			(
				"mail_llm_quarantined_total",
				"Messages quarantined after the LLM antispam hook answered spam.",
				&self.llm_quarantined,
			),
			(
				"mail_llm_failed_total",
				"LLM antispam hook calls that failed (the message was accepted).",
				&self.llm_failed,
			),
			(
				"mail_url_scan_incomplete_total",
				"Messages whose URLs the DNSBL screen read only in part, a limit being reached.",
				&self.url_scan_incomplete,
			),
			(
				"mail_send_limited_new_recipients_total",
				"Submissions refused because the account would exceed the daily cap on first-time recipients.",
				&self.send_limited_new_recipients,
			),
			(
				"mail_bayes_training_dropped_total",
				"Bayesian training jobs dropped: a bounded hand-off queue was full, or the source had used its share of the shared corpus.",
				&self.bayes_training_dropped,
			),
			(
				"mail_bayes_learning_unreadable_total",
				"Lessons from a user's decisions that the worker could not read because the message was gone.",
				&self.bayes_learning_unreadable,
			),
			(
				"mail_bayes_learning_failed_total",
				"Lessons from a user's decisions that the database refused; nothing was recorded.",
				&self.bayes_learning_failed,
			),
			(
				"mail_bayes_learning_refused_total",
				"Lessons from a user's decisions refused by an account's ceiling or day budget.",
				&self.bayes_learning_refused,
			),
			(
				"mail_subjectpass_passed_total",
				"Unauthenticated messages accepted by a valid SubjectPass token in the subject.",
				&self.subjectpass_passed,
			),
			(
				"mail_subjectpass_challenged_total",
				"Unauthenticated messages refused with a SubjectPass challenge.",
				&self.subjectpass_challenged,
			),
		] {
			families.push(single(name, help, counter));
		}
		families
	}
}
