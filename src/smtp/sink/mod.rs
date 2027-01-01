//! Destination for messages accepted by the SMTP server.

use super::session::AcceptedMessage;

mod submitter;
pub use submitter::SubmitterId;

/// Receives accepted messages. The real implementation will be the storage
/// layer; tests and early milestones use the in-memory sink.
pub trait MessageSink: Send + Sync {
	/// Persist an accepted message. Returning an error makes the server
	/// answer with a transient failure so the client retries later.
	fn deliver(&self, message: AcceptedMessage) -> Result<(), SinkError>;

	/// Take a report the server wrote itself (a failure or delay notice).
	/// Unlike mail from elsewhere it is never retried by a sender: a sink that
	/// can tell must not fail it once part of the work is done, so that a
	/// retry by the caller does not repeat that part.
	fn deliver_report(&self, message: AcceptedMessage) -> Result<(), SinkError> {
		self.deliver(message)
	}

	/// Take a message that `account`, one of this server's own accounts,
	/// submitted (SMTP after AUTH, `/api/v1/send`, JMAP
	/// `EmailSubmission/set`), where [`MessageSink::deliver`] takes mail
	/// that arrived from elsewhere. The outbound queue entry (if the message
	/// leaves the server) is stored under `queue_id`, so the submitter can
	/// hand that id back to its client. A sink that never queues has nothing
	/// to name and delivers as usual; a sink that queues, or that treats
	/// submissions differently, overrides this.
	///
	/// `submission` carries what the server decided about it: the class it
	/// granted and the caller-supplied correlation map the API may attach
	/// (see `POST /api/v1/send`). The spool stores both on the envelope; the
	/// map is never written into the message itself.
	fn submit(
		&self,
		message: AcceptedMessage,
		queue_id: uuid::Uuid,
		account: &str,
		submission: &Submission,
	) -> Result<(), SinkError> {
		let _ = (queue_id, account);
		// A sink that does not keep evidence must not take mail whose
		// evidence is mandatory: it would be sent, with nothing to show.
		if submission.class.evidence_mandatory() {
			return Err(SinkError::EvidenceUnavailable(
				"this sink keeps no evidence".into(),
			));
		}
		self.deliver(message)
	}

	/// [`submit`](Self::submit) for a held submission that is handed on at its
	/// release, possibly again after a failure. A sink that delivers some
	/// recipients before it fails appends each recipient it has finished with
	/// to `served`, so that the next attempt leaves them out. The default
	/// delivers all or nothing and appends nothing.
	///
	/// A sink that queues may leave the queue entry staged, written but not
	/// yet queued: [`publish_released`](Self::publish_released) queues it once
	/// the caller has recorded that the hand-on is done. A staged entry of the
	/// same `queue_id` is replaced.
	#[allow(clippy::ptr_arg)]
	fn submit_released(
		&self,
		message: AcceptedMessage,
		queue_id: uuid::Uuid,
		account: &str,
		submission: &Submission,
		served: &mut Vec<String>,
	) -> Result<(), SinkError> {
		let _ = served;
		self.submit(message, queue_id, account, submission)
	}

	/// Queue the entry [`submit_released`](Self::submit_released) staged
	/// under `queue_id`. Nothing to do when there is none: it was queued
	/// before, or the sink stages nothing.
	fn publish_released(&self, queue_id: uuid::Uuid) -> Result<(), SinkError> {
		let _ = queue_id;
		Ok(())
	}

	/// Drop the entry staged under `queue_id`, if any, because the submission
	/// is not handed on now.
	fn discard_released(&self, queue_id: uuid::Uuid) -> Result<(), SinkError> {
		let _ = queue_id;
		Ok(())
	}

	/// Drop the staged entries of held submissions other than `claimed` that
	/// were written at `before` or earlier, and return how many.
	fn sweep_released(
		&self,
		claimed: &[uuid::Uuid],
		before: std::time::SystemTime,
	) -> Result<usize, SinkError> {
		let _ = (claimed, before);
		Ok(0)
	}
}

/// What the server decided about a submission, besides the message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Submission {
	/// The caller-supplied correlation map (API only; empty for SMTP).
	pub extra: std::collections::BTreeMap<String, String>,
	/// The class the server granted.
	pub class: crate::evidence::MailClass,
	/// The identifier of the submitting account that its queue entry keeps.
	pub account_id: SubmitterId,
}

impl Submission {
	/// A submission of `class` with no correlation map.
	pub fn of_class(class: crate::evidence::MailClass) -> Self {
		Submission {
			extra: std::collections::BTreeMap::new(),
			class,
			account_id: SubmitterId::Current,
		}
	}
}

/// Why a delivery could not be accepted.
#[derive(Debug, thiserror::Error)]
pub enum SinkError {
	/// No local copy fits the recipient mailbox quota.
	#[error("mailbox full: {0}")]
	MailboxFull(String),
	/// Storage is unavailable right now (transient): disk full, network
	/// error talking to the spool, mutex poisoned. The caller should answer
	/// with a 4xx so the client retries later.
	#[error("storage unavailable: {0}")]
	Unavailable(String),
	/// The antivirus found this signature in a submitted message. Permanent:
	/// the same message is refused again however often it is retried.
	#[error("virus detected ({0})")]
	VirusDetected(String),
	/// The attachment policy refused a submitted message; the reason codes,
	/// comma separated. Permanent like a virus.
	#[error("attachment type not accepted ({0})")]
	AttachmentRefused(String),
	/// The content scan could not run now (busy, or clamd failing with
	/// `clamd_on_error = "defer"`). Temporary: the client retries and
	/// nothing passes unscanned.
	#[error("content scan unavailable")]
	ScanUnavailable,
	/// The message is over what clamd can take, and `clamd_on_error =
	/// "defer"` lets nothing pass unscanned. Permanent: a retry is just as
	/// large.
	#[error("message too large for the content scan")]
	ScanTooLarge,
	/// Transactional mail whose evidence cannot be recorded, or that is held
	/// while the evidence does not verify. Transient: the client retries.
	#[error("evidence unavailable: {0}")]
	EvidenceUnavailable(String),
	/// The message has more header fields than a Sieve filter reads, so
	/// some could not be seen by the recipient's rules. Permanent.
	#[error("too many header fields")]
	TooManyHeaderFields,
	/// A local recipient no longer exists (its account or domain was
	/// removed). Carries the address as the client wrote it. Permanent for a
	/// report the server wrote to it: trying again finds the same. Inbound
	/// mail is still answered with a retry.
	#[error("recipient gone: {0}")]
	Gone(String),
}

impl SinkError {
	/// Whether the delivery failed for want of storage or of a recipient
	/// that is gone, which the operator should see in the log; the other
	/// refusals are the message's own doing.
	pub fn is_storage_fault(&self) -> bool {
		matches!(self, SinkError::Unavailable(_) | SinkError::Gone(_))
	}

	/// The SMTP reply that refuses the message for this reason.
	pub fn smtp_reply(&self) -> crate::smtp::reply::Reply {
		self.smtp_reply_with(crate::config::MailboxFull::Temporary)
	}

	/// [`Self::smtp_reply`] with a full mailbox answered as `mailbox_full`
	/// says.
	pub fn smtp_reply_with(
		&self,
		mailbox_full: crate::config::MailboxFull,
	) -> crate::smtp::reply::Reply {
		use crate::smtp::reply::Reply;
		match self {
			SinkError::MailboxFull(_) => crate::smtp::quota::full_reply(mailbox_full),
			SinkError::Unavailable(_) | SinkError::Gone(_) => {
				Reply::single(451, "4.3.0 temporary storage failure, try again")
			}
			SinkError::EvidenceUnavailable(_) => Reply::single(
				451,
				"4.3.0 transactional mail cannot be recorded as evidence right now, try again later",
			),
			SinkError::VirusDetected(signature) => Reply::single(
				554,
				&format!("5.7.1 message rejected: virus detected ({signature})"),
			),
			SinkError::AttachmentRefused(_) => {
				Reply::single(550, "5.7.1 attachment type not accepted")
			}
			SinkError::ScanUnavailable => {
				Reply::single(451, "4.7.1 content scan unavailable, try again later")
			}
			SinkError::ScanTooLarge => {
				Reply::single(552, "5.3.4 message too large for the content scan")
			}
			SinkError::TooManyHeaderFields => {
				Reply::single(554, "5.6.0 too many header fields in this message")
			}
		}
	}
}

/// In-memory sink: collects messages, for tests and early development.
#[derive(Debug, Default)]
pub struct MemorySink {
	messages: std::sync::Mutex<Vec<AcceptedMessage>>,
}

impl MemorySink {
	/// Create an empty sink.
	pub fn new() -> Self {
		Self::default()
	}

	/// Messages delivered so far.
	pub fn messages(&self) -> Vec<AcceptedMessage> {
		self.messages.lock().expect("sink mutex poisoned").clone()
	}
}

impl MessageSink for MemorySink {
	fn deliver(&self, message: AcceptedMessage) -> Result<(), SinkError> {
		self.messages
			.lock()
			.map_err(|_| SinkError::Unavailable("sink mutex poisoned".into()))?
			.push(message);
		Ok(())
	}
}

#[cfg(test)]
mod tests;
