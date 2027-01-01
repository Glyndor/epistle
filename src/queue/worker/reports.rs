//! What the worker does with the outcome of a recipient: suppression, the
//! failure webhook, the failure report (DSN) and the delay warning.

use super::Refusal;
use super::Worker;
use super::conversation::Conversation;
use crate::queue::bounce::ReportRecipient;
use crate::queue::client::DeliveryError;
use crate::queue::reply::{FailureClass, classify_reason};
use crate::smtp::trace::header_values;
use crate::storage::delivery_log::AddressAttempt;
use crate::storage::{DeliveryOutcome, DeliveryRecord, RecipientStatus, SpoolEntry};

/// Extract the `Message-ID:` header from a spooled message, when one
/// is present. None is returned when the message body does not
/// carry the header or when the worker has not loaded the body
/// (the entry is delivered without reading the bytes after the
/// envelope settles).
fn message_id_of(entry: &SpoolEntry) -> Option<String> {
	let value = header_values(&entry.data, "message-id");
	value.into_iter().next()
}

/// The number of the attempt a conversation just made for `recipient`,
/// counting from one: those recorded before it, plus this one.
pub(super) fn attempt_of(entry: &SpoolEntry, recipient: &str) -> u32 {
	entry
		.envelope
		.recipient_state(recipient)
		.attempts
		.saturating_add(1)
}

/// Whether a deferral for `reason` of a recipient now in `state` writes a
/// `deferred` record: when the reply differs from the one before, and the
/// recipient has fewer than [`crate::queue::limits::MAX_DEFERRALS_LOGGED`] already.
/// A destination down for days repeating one reply adds nothing after the
/// first, and one that words every reply differently adds a bounded few.
pub(super) fn logs_deferral(state: &crate::storage::RecipientState, reason: &str) -> bool {
	state.last_error.as_deref() != Some(reason)
		&& state.deferrals_logged < crate::queue::limits::MAX_DEFERRALS_LOGGED
}

impl Worker {
	/// Write one per-recipient outcome to the delivery log, when the log
	/// is enabled. A best-effort writer: a failed `append` is logged and
	/// otherwise ignored, the same as the webhook and the bounce sink
	/// (mail flow must not be blocked by a logging error). The `reply`
	/// field is truncated to 200 bytes of UTF-8 by the caller; the worker
	/// passes it through unchanged.
	fn log_outcome(
		&self,
		envelope: &crate::storage::Envelope,
		recipient: &str,
		outcome: DeliveryOutcome,
		(remote, addresses): (Option<&str>, &[AddressAttempt]),
		reply: Option<&str>,
		attempt: u32,
	) {
		let Some(log) = &self.delivery_log else {
			return;
		};
		let record = DeliveryRecord {
			time: self.now_epoch(),
			spool_id: envelope.id,
			account: envelope.account.clone(),
			from: envelope.reverse_path.clone(),
			recipient: recipient.to_string(),
			outcome,
			remote: remote
				.filter(|value| !value.is_empty() && *value != "-")
				.map(str::to_string),
			reply: reply.map(str::to_string),
			attempt,
			extra: envelope.extra.clone(),
			class: envelope.class,
		};
		if let Err(error) = log.append_reached(&record, envelope.account_id, addresses) {
			tracing::warn!(id = %envelope.id, %error, "delivery log write failed");
		}
	}

	/// Keep the enhanced code at the head and reserve room for the fixed
	/// provider cause. The entire log reply still fits its 200-byte bound.
	pub(super) fn bounded_reply(reply: &str) -> String {
		let suffix = crate::queue::reply::provider_cause(reply)
			.map(|cause| format!("; cause: {}", cause.sentence()))
			.unwrap_or_default();
		let limit = 200usize.saturating_sub(suffix.len());
		let mut out = String::new();
		for ch in reply.chars() {
			if out.len() + ch.len_utf8() > limit {
				break;
			}
			out.push(ch);
		}
		out.push_str(&suffix);
		out
	}

	/// The `due` recipients of an entry, minus those on a suppression
	/// list (globally or for the sending account). Those hard-bounced before:
	/// they are recorded as failed with no second report, and never contacted.
	pub(super) fn skip_suppressed(
		&self,
		id: uuid::Uuid,
		envelope: &crate::storage::Envelope,
		due: Vec<String>,
	) -> std::io::Result<Vec<String>> {
		let Some(suppression) = &self.suppression else {
			return Ok(due);
		};
		let now = self.now_epoch();
		// The lists are keyed by sender: the envelope sender and, for a message
		// an account submitted, the addresses it is written under.
		let senders = std::iter::once(&envelope.reverse_path).chain(&envelope.authors);
		let senders: Vec<&String> = senders.collect();
		// A list that cannot be checked is an error, not "not suppressed": the
		// entry is left as it is for the next pass and nobody is contacted.
		let mut skipped = Vec::new();
		let mut kept = Vec::new();
		for recipient in due {
			if suppression.try_is_blocked_for(&senders, &recipient, now)? {
				skipped.push(recipient);
			} else {
				kept.push(recipient);
			}
		}
		let due = kept;
		if !skipped.is_empty() {
			tracing::debug!(%id, ?skipped, "not delivering to suppressed recipients");
			self.spool.update_envelope(id, |envelope| {
				for recipient in &skipped {
					let mut state = envelope.recipient_state(recipient);
					state.status = RecipientStatus::Failed;
					state.reported = true;
					state.last_error = Some("recipient is on the suppression list".into());
					envelope.set_recipient_state(recipient, state);
					super::evidence::intend(
						envelope,
						&super::evidence::Recorded {
							recipient,
							result: crate::evidence::record::OutcomeKind::Suppressed,
							attempt: 0,
							remote: None,
							reply: Some("recipient is on the suppression list"),
							facts: None,
						},
					);
				}
				envelope.settle();
			})?;
			for recipient in &skipped {
				self.record_outcome(
					envelope,
					super::evidence::Recorded {
						recipient,
						result: crate::evidence::record::OutcomeKind::Suppressed,
						attempt: 0,
						remote: None,
						reply: Some("recipient is on the suppression list"),
						facts: None,
					},
				);
				self.log_outcome(
					envelope,
					recipient,
					DeliveryOutcome::Suppressed,
					(None, &[]),
					Some("recipient is on the suppression list"),
					0,
				);
				self.notify_suppressed(id, recipient, envelope);
			}
		}
		Ok(due)
	}

	/// Act on the recipients a conversation failed for good: suppress them
	/// and notify the webhook.
	pub(super) fn after_conversation(
		&self,
		id: uuid::Uuid,
		entry: &SpoolEntry,
		conversation: &Conversation,
	) {
		if conversation.held_until.is_some() {
			// Nothing was attempted: the recipients only wait for a hold.
			return;
		}
		let remote = conversation.remote.as_deref().unwrap_or("-");
		let message_id = message_id_of(entry);
		let retry_now = conversation.retry_now();
		for (recipient, result) in &conversation.results {
			if conversation.capped_for(recipient).is_some() {
				// Over the warm-up cap: not attempted, nothing to report.
				continue;
			}
			if retry_now.contains(recipient) {
				tracing::debug!(%id, %recipient, remote, "left for another transaction");
				continue;
			}
			match result {
				Ok(()) => {
					tracing::debug!(%id, %recipient, remote, "delivered");
					self.record_outcome(
						&entry.envelope,
						super::evidence::Recorded {
							recipient,
							result: crate::evidence::record::OutcomeKind::Delivered,
							attempt: attempt_of(entry, recipient),
							remote: Some(remote),
							reply: None,
							facts: Some(&conversation.facts),
						},
					);
					self.log_outcome(
						&entry.envelope,
						recipient,
						DeliveryOutcome::Delivered,
						(Some(remote), &conversation.addresses),
						Some(&Self::bounded_reply(
							conversation.facts.reply.as_deref().unwrap_or("250 OK"),
						)),
						attempt_of(entry, recipient),
					);
					self.notify_delivered(
						id,
						recipient,
						message_id.clone(),
						conversation.remote.clone(),
						&entry.envelope,
					);
				}
				Err(DeliveryError::Transient(reason)) => {
					let class = classify_reason(reason, false).class.label();
					let cause =
						crate::queue::reply::provider_cause(reason).map(|cause| cause.sentence());
					let before = entry.envelope.recipient_state(recipient);
					let attempts = before.attempts;
					tracing::debug!(%id, %recipient, remote, class, cause, %reason, "delivery deferred");
					if logs_deferral(&before, reason) {
						self.log_outcome(
							&entry.envelope,
							recipient,
							DeliveryOutcome::Deferred,
							(Some(remote), &conversation.addresses),
							Some(&Self::bounded_reply(reason)),
							attempts.saturating_add(1),
						);
					}
					self.notify_delayed(
						id,
						recipient,
						reason,
						conversation.remote.clone(),
						attempts,
						&entry.envelope,
					);
				}
				Err(DeliveryError::Permanent(reason)) => {
					let verdict = classify_reason(reason, true);
					let class = verdict.class.label();
					let cause =
						crate::queue::reply::provider_cause(reason).map(|cause| cause.sentence());
					tracing::warn!(%id, %recipient, remote, class, cause, %reason, "delivery failed");
					self.record_outcome(
						&entry.envelope,
						super::evidence::Recorded {
							recipient,
							result: crate::evidence::record::OutcomeKind::Bounced,
							attempt: attempt_of(entry, recipient),
							remote: Some(remote),
							reply: Some(reason),
							facts: None,
						},
					);
					self.log_outcome(
						&entry.envelope,
						recipient,
						DeliveryOutcome::Failed,
						(Some(remote), &conversation.addresses),
						Some(&Self::bounded_reply(reason)),
						attempt_of(entry, recipient),
					);
					if verdict.class == FailureClass::PolicyRejected {
						// Not the address: the remote does not want mail from
						// us. The operator has to look at the sending side.
						let refusal = Refusal::of(reason, remote, &self.ehlo_hostname);
						tracing::warn!(%id, remote, %reason, "{}", refusal.advice());
						if refusal == Refusal::Reputation {
							self.metric(|m| m.outbound_policy_rejected());
						}
					}
					// Only a reply proving the address bad suppresses it, and
					// only the remote's answer for that recipient: a refusal of
					// the sender or of the session applies to every recipient
					// and says nothing about the address. A policy refusal, a
					// full or disabled mailbox, a message too big say nothing
					// about the address either.
					if verdict.suppress && conversation.answered.contains(recipient) {
						self.suppress(&entry.envelope, recipient, reason);
					}
					self.notify_failed(
						id,
						recipient,
						reason,
						conversation.remote.clone(),
						&entry.envelope,
					);
				}
			}
		}
	}

	/// Count a permanent bounce of mail of `envelope` to `recipient`, with
	/// the reply that proved it bad. At the operator's threshold the address
	/// is suppressed in the scopes and for the lifetime they chose, so future
	/// mail to it is not even attempted. The lists are keyed by the sender; the
	/// account that submitted the message is given apart, so that the bounce
	/// counts carry its identifier.
	fn suppress(&self, envelope: &crate::storage::Envelope, recipient: &str, reason: &str) {
		if let Some(suppression) = &self.suppression {
			let now = self.now_epoch();
			if let Err(error) = suppression.record_bounce_as(
				&self.suppression_rules,
				envelope.account.as_deref(),
				&envelope.reverse_path,
				recipient,
				reason,
				now,
			) {
				tracing::warn!(kind = ?error.kind(), "cannot record a suppression");
			}
		}
	}

	/// Fire the advisory delivery-failure webhook for one recipient, with
	/// the class of the failure and the server that answered.
	fn notify_failed(
		&self,
		id: uuid::Uuid,
		recipient: &str,
		reason: &str,
		remote: Option<String>,
		envelope: &crate::storage::Envelope,
	) {
		if let Some(webhook) = &self.webhook {
			let webhook = webhook.clone();
			let event = crate::webhook::WebhookEvent::DeliveryFailed {
				spool_id: Some(id),
				recipient: recipient.to_string(),
				reason: reason.to_string(),
				class: classify_reason(reason, true).class.label().to_string(),
				remote,
				extra: envelope.extra.clone(),
			};
			let domain = envelope.owner.clone();
			tokio::spawn(async move { webhook.notify_for(domain.as_deref(), &event).await });
		}
	}

	/// Fire a `Delivered` webhook for one recipient. The recipient is
	/// the one the remote server accepted; the `message_id` is the
	/// `Message-ID:` of the message (when one was stamped before the
	/// queue took the entry).
	fn notify_delivered(
		&self,
		id: uuid::Uuid,
		recipient: &str,
		message_id: Option<String>,
		remote: Option<String>,
		envelope: &crate::storage::Envelope,
	) {
		let Some(webhook) = &self.webhook else {
			return;
		};
		let webhook = webhook.clone();
		let event = crate::webhook::WebhookEvent::Delivered {
			spool_id: id,
			recipient: recipient.to_string(),
			message_id,
			remote,
			extra: envelope.extra.clone(),
		};
		let domain = envelope.owner.clone();
		tokio::spawn(async move { webhook.notify_for(domain.as_deref(), &event).await });
	}

	/// Fire a `Delayed` webhook for one recipient. Sent at most once
	/// per (recipient, message). The caller passes `attempts_before`:
	/// the recipient's `attempts` counter BEFORE this conversation
	/// incremented it. `attempts_before == 0` means "this was the first
	/// attempt that failed transiently" so we fire the event; any later
	/// deferral stays quiet so retries do not spam the endpoint. The
	/// JSON carries `attempt = attempts_before + 1`, the attempt number
	/// that produced the deferral (the first attempt is `1`).
	fn notify_delayed(
		&self,
		id: uuid::Uuid,
		recipient: &str,
		reason: &str,
		remote: Option<String>,
		attempts_before: u32,
		envelope: &crate::storage::Envelope,
	) {
		let Some(webhook) = &self.webhook else {
			return;
		};
		if attempts_before > 0 {
			return;
		}
		let webhook = webhook.clone();
		let event = crate::webhook::WebhookEvent::Delayed {
			spool_id: id,
			recipient: recipient.to_string(),
			reason: reason.to_string(),
			remote,
			attempt: attempts_before + 1,
			extra: envelope.extra.clone(),
		};
		let domain = envelope.owner.clone();
		tokio::spawn(async move { webhook.notify_for(domain.as_deref(), &event).await });
	}

	/// Fire a `Suppressed` webhook for one recipient.
	fn notify_suppressed(
		&self,
		id: uuid::Uuid,
		recipient: &str,
		envelope: &crate::storage::Envelope,
	) {
		let Some(webhook) = &self.webhook else {
			return;
		};
		let webhook = webhook.clone();
		let event = crate::webhook::WebhookEvent::Suppressed {
			spool_id: id,
			recipient: recipient.to_string(),
			extra: envelope.extra.clone(),
		};
		let domain = envelope.owner.clone();
		tokio::spawn(async move { webhook.notify_for(domain.as_deref(), &event).await });
	}

	/// Give up on the pending recipients of an expired message: each fails
	/// with the last reason it was deferred for.
	pub(super) fn expire(&self, id: uuid::Uuid, pending: &[String]) -> std::io::Result<()> {
		let envelope = self.spool.update_envelope(id, |envelope| {
			for recipient in pending {
				let mut state = envelope.recipient_state(recipient);
				state.status = RecipientStatus::Failed;
				state.expired = true;
				if state.last_error.is_none() {
					state.last_error = Some("message expired in the queue".into());
				}
				let reason = state.last_error.clone().unwrap_or_default();
				let (attempts, remote) = (state.attempts, state.remote.clone());
				envelope.set_recipient_state(recipient, state);
				super::evidence::intend(
					envelope,
					&super::evidence::Recorded {
						recipient,
						result: crate::evidence::record::OutcomeKind::Expired,
						attempt: attempts,
						remote: remote.as_deref(),
						reply: Some(&reason),
						facts: None,
					},
				);
			}
			envelope.settle();
		})?;
		for recipient in pending {
			let state = envelope.recipient_state(recipient);
			let reason = state.last_error.as_deref().unwrap_or_default();
			let class = classify_reason(reason, false).class.label();
			let remote = state.remote.as_deref().unwrap_or("-");
			tracing::warn!(%id, %recipient, remote, class, %reason, "giving up: message expired");
			self.record_outcome(
				&envelope,
				super::evidence::Recorded {
					recipient,
					result: crate::evidence::record::OutcomeKind::Expired,
					attempt: state.attempts,
					remote: state.remote.as_deref(),
					reply: Some(reason),
					facts: None,
				},
			);
			self.log_outcome(
				&envelope,
				recipient,
				DeliveryOutcome::Failed,
				(state.remote.as_deref(), &[]),
				Some(&Self::bounded_reply(reason)),
				state.attempts,
			);
			self.notify_failed(id, recipient, reason, state.remote.clone(), &envelope);
		}
		Ok(())
	}

	/// Send the one-time "delivery delayed" warning DSN for a still-queued entry.
	pub(super) fn warn_delayed(&self, id: uuid::Uuid) {
		let Ok(entry) = self.spool.load(id) else {
			return;
		};
		let envelope = &entry.envelope;
		if envelope.delay_warned {
			return;
		}
		// Only the recipients still pending are delayed; NOTIFY=DELAY is not
		// modelled separately, so the failure opt-out also silences this.
		let recipients = report_recipients(envelope, &envelope.pending());
		let plan = self.delay_plan(id, envelope);
		if !recipients.is_empty()
			&& let Some(mut message) = crate::queue::bounce::build_delay_warning(
				&self.ehlo_hostname,
				&envelope.reverse_path,
				&recipients,
				Some(&plan),
				&entry.data,
				std::time::SystemTime::now(),
				self.auto_submitted,
				self.auto_response_suppress,
			) {
			// The warning of a message that asked for REQUIRETLS asks for it too,
			// as its failure report does.
			message.require_tls = envelope.require_tls;
			// The warning is advisory and attempted once, whatever came of it.
			let _ = self.send_report(id, message, "delay warning");
		}
		// Mark warned regardless, so it is attempted at most once.
		if let Err(error) = self.spool.mark_delay_warned(id) {
			tracing::warn!(%id, %error, "failed to record delay warning");
		}
	}
}
/// The report lines for `recipients`, leaving out those that asked for no
/// DSN (`NOTIFY=NEVER`, RFC 3461).
pub(super) fn report_recipients(
	envelope: &crate::storage::Envelope,
	recipients: &[String],
) -> Vec<ReportRecipient> {
	recipients
		.iter()
		.filter(|recipient| !envelope.no_dsn.contains(recipient))
		.map(|recipient| {
			let state = envelope.recipient_state(recipient);
			ReportRecipient {
				recipient: recipient.clone(),
				reason: state.last_error.unwrap_or_default(),
				remote: state.remote,
				expired: state.expired,
			}
		})
		.collect()
}
