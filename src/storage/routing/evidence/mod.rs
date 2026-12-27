//! Submissions that keep evidence.
//!
//! When every recipient is remote, the acceptance is recorded by the spool
//! itself, between the staged write and the rename that queues the
//! message, over the exact (DKIM-signed) bytes queued. With local
//! recipients the message is delivered before anything is queued, so the
//! acceptance is recorded first, over the bytes as submitted. Either way,
//! for `transactional` mail an acceptance that cannot be written durably
//! refuses the message, and so does a held evidence gate.

use std::cell::Cell;
use std::sync::Arc;

use super::{MAILBOX_FULL_REPLY, Route, SplitDelivery};
use crate::evidence::MailClass;
use crate::evidence::record::{OutcomeKind, Retention};
use crate::evidence::service::{Delivery, EvidenceService, Submitted};
use crate::smtp::address::Address;
use crate::smtp::directory::Resolution;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{SinkError, Submission};
use crate::storage::StoreOptions;
use crate::storage::delivery::Refusal;

impl SplitDelivery {
	/// Record the evidence of submissions through `service`.
	pub fn with_evidence(mut self, service: Arc<EvidenceService>) -> Self {
		self.evidence = Some(service);
		self
	}

	/// The retention this submission keeps, `None` when it keeps none. A
	/// transactional submission is refused when there is no service or its
	/// gate holds transactional mail, and any submission is refused while the
	/// retention policy cannot be read: the message would be kept under a
	/// lesser rule than the one that applies, and that cannot be repaired
	/// afterwards.
	pub(super) fn evidence_for(
		&self,
		account: &str,
		message: &AcceptedMessage,
		class: MailClass,
	) -> Result<Option<Retention>, SinkError> {
		let Some(service) = &self.evidence else {
			return match class.evidence_mandatory() {
				true => Err(SinkError::EvidenceUnavailable("no evidence log".into())),
				false => Ok(None),
			};
		};
		if class.evidence_mandatory()
			&& let Some(reason) = service.held()
		{
			return Err(SinkError::EvidenceUnavailable(reason));
		}
		// The tenant is the author's, not the envelope sender's, which the
		// submitter chooses among the addresses it owns.
		let author = crate::dmarc::author::sole_address(&message.data, &message.reverse_path);
		service.retention(account, &author, class).map_err(|error| {
			tracing::warn!(%error, %class, "the evidence policy cannot be read; the message is refused");
			SinkError::EvidenceUnavailable("the evidence policy cannot be read".into())
		})
	}

	/// How many recipients leave the server.
	fn remote_count(&self, message: &AcceptedMessage) -> usize {
		message
			.recipients
			.iter()
			.filter(|recipient| {
				Address::parse(recipient).is_ok_and(|address| {
					matches!(
						self.directory.current().resolve(&address),
						Resolution::NotLocal
					)
				})
			})
			.count()
	}

	/// Whether every recipient leaves the server.
	fn all_remote(&self, message: &AcceptedMessage) -> bool {
		self.remote_count(message) == message.recipients.len()
	}

	pub(super) fn route_with_evidence(
		&self,
		mut message: AcceptedMessage,
		queue_id: uuid::Uuid,
		account: &str,
		submission: &Submission,
		retention: Retention,
		(served, route): (&mut Vec<String>, Route),
	) -> Result<(), SinkError> {
		let Some(service) = self.evidence.clone() else {
			return Err(SinkError::EvidenceUnavailable("no evidence log".into()));
		};
		let class = submission.class;
		if !self.all_remote(&message) {
			// Local and remote recipients at once: the remote copy is signed
			// here, once, and the acceptance is recorded over those bytes.
			let mut outbound = message.clone();
			if self.remote_count(&message) > 0 {
				self.sign_outbound(&mut outbound);
			}
			let signed = outbound.data;
			let submitted = Submitted {
				spool_id: queue_id,
				account,
				account_id: submission.account_id.of(account),
				class,
				from: &message.reverse_path,
				recipients: &message.recipients,
				data: &signed,
			};
			record_or_refuse(service.accept(&submitted, retention), class)?;
			let mut local = None;
			let routed = self.route_reporting(
				message,
				(
					queue_id,
					Some((account, submission.account_id)),
					&submission.extra,
				),
				(class, Some(retention.days)),
				Some(signed),
				&mut local,
				route,
			);
			// What was delivered on this server has its ending now, so the
			// message can be shown whole; and an acceptance that was
			// delivered here is not "abandoned: nothing was sent".
			if let Some(done) = &local {
				record_local(&service, queue_id, (class, account), retention.days, done);
				served.extend_from_slice(&done.recipients);
			}
			if let Err(error) = &routed
				&& local.is_none()
			{
				abandon(&service, (queue_id, account), error);
			}
			return routed;
		}
		self.sign_outbound(&mut message);
		let hook_failed = Cell::new(false);
		let record = |bytes: &[u8]| {
			let submitted = Submitted {
				spool_id: queue_id,
				account,
				account_id: submission.account_id.of(account),
				class,
				from: &message.reverse_path,
				recipients: &message.recipients,
				data: bytes,
			};
			let recorded = service.accept(&submitted, retention);
			match (&recorded, class.evidence_mandatory()) {
				(Err(_), true) => hook_failed.set(true),
				(Err(error), false) => {
					tracing::warn!(%error, %class, "evidence not recorded; the message is still sent");
					return Ok(());
				}
				_ => {}
			}
			recorded
		};
		let owner = crate::webhook::account_owner(&self.directory.current(), account);
		let options = StoreOptions {
			account: Some(account),
			extra: &submission.extra,
			owner: owner.as_deref(),
			class,
			evidence: Some(&record),
			retain_days: retention.days,
		};
		match self.queue_entry(&message, queue_id, &options, submission.account_id, route) {
			Ok(()) => Ok(()),
			Err(error) if hook_failed.get() => {
				Err(SinkError::EvidenceUnavailable(error.kind().to_string()))
			}
			Err(error) => {
				let error = SinkError::Unavailable(error.to_string());
				abandon(&service, (queue_id, account), &error);
				Err(error)
			}
		}
	}
}

/// Record the ending of each recipient delivered on this server: delivered,
/// or refused, by a rule of theirs or by a full mailbox. A recipient that
/// reached an account which refused it is recorded as bounced, even when
/// another account it reached stored it. Best effort, like the abandonment:
/// the message is already in the mailbox.
fn record_local(
	service: &EvidenceService,
	id: uuid::Uuid,
	(class, account): (MailClass, &str),
	retain_days: u32,
	done: &super::LocalDone,
) {
	for recipient in &done.recipients {
		// A refusal with its reason is the one the sender is told of, so it
		// is the one recorded when another account refused it as full.
		let reaching = || {
			done.refused
				.iter()
				.filter(|refusal| refusal.recipients.contains(recipient))
		};
		let refusal = reaching()
			.find(|refusal| refusal.reason.is_some())
			.or_else(|| reaching().next());
		let (result, reply) = match refusal {
			Some(Refusal {
				reason: Some(reason),
				..
			}) => (OutcomeKind::Bounced, Some(reason.as_str())),
			Some(Refusal { reason: None, .. }) => (OutcomeKind::Bounced, Some(MAILBOX_FULL_REPLY)),
			None => (OutcomeKind::Delivered, None),
		};
		let outcome = service.outcome(&Delivery {
			spool_id: id,
			class,
			recipient,
			result,
			attempt: 1,
			remote: None,
			reply,
			tls: None,
			dane: false,
			mta_sts: None,
			retain_days,
			account: Some(account),
		});
		if let Err(error) = outcome {
			tracing::warn!(%id, %error, "could not record the delivery of a local recipient");
		}
	}
}

/// Mandatory evidence that could not be written refuses the message.
fn record_or_refuse(recorded: std::io::Result<()>, class: MailClass) -> Result<(), SinkError> {
	match recorded {
		Ok(()) => Ok(()),
		Err(error) if class.evidence_mandatory() => {
			Err(SinkError::EvidenceUnavailable(error.kind().to_string()))
		}
		Err(error) => {
			tracing::warn!(%error, %class, "evidence not recorded; the message is still sent");
			Ok(())
		}
	}
}

/// Best effort: the acceptance is on record, the message is not queued.
fn abandon(service: &EvidenceService, (id, account): (uuid::Uuid, &str), why: &SinkError) {
	let reason = match why {
		SinkError::VirusDetected(_) => "refused by the antivirus",
		SinkError::AttachmentRefused(_) => "refused by the attachment policy",
		SinkError::ScanUnavailable => "the content scan was unavailable",
		SinkError::ScanTooLarge => "too large for the content scan",
		SinkError::EvidenceUnavailable(_) => "evidence unavailable",
		SinkError::Unavailable(_) => "storage unavailable",
		SinkError::Gone(_) => "recipient gone",
		SinkError::MailboxFull(_) => "mailbox full",
		SinkError::TooManyHeaderFields => "too many header fields",
	};
	if let Err(error) = service.abandon_for(Some(account), id, reason) {
		tracing::warn!(%id, %error, "could not record an abandoned submission");
	}
}

#[cfg(test)]
mod tests;
