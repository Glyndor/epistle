//! Plain-English explanations for the failure and delay reports: one sentence
//! for the cause of each recipient's failure, and the retry schedule of a
//! delayed message.

use std::time::SystemTime;

use crate::clock;
use crate::queue::reply::{FailureClass, classify, classify_reason};

/// When a delayed message is tried next, and when this server gives up on it.
#[derive(Debug, Clone)]
pub struct RetryPlan {
	/// When the next attempt is due, or `None` when no pending recipient has
	/// an attempt still ahead.
	pub next_attempt: Option<SystemTime>,
	/// When this server stops trying and reports the recipients as failed.
	pub give_up: SystemTime,
}

/// The plain-English cause of a recipient's failure or delay, given its
/// `reason` (a remote reply, a local one, or nothing yet). `delayed` selects
/// the wording of a delay warning, which says that delivery is still being
/// tried and needs no action from the sender.
pub(super) fn sentence(reason: &str, delayed: bool) -> &'static str {
	if reason.is_empty() {
		return if delayed {
			"It has not been tried yet."
		} else {
			"This server could not deliver it. Ask your mail administrator."
		};
	}
	if let Some((enhanced, _)) = crate::queue::local_failure::parse(reason) {
		match enhanced.subject {
			7 => {
				return if delayed {
					"This server cannot yet open a connection secure enough for this message."
				} else {
					"This server could not open a connection secure enough for this message, so it was not handed over. Ask your mail administrator to check it."
				};
			}
			4 => {
				return if delayed {
					"This server cannot reach the receiving side yet."
				} else {
					"This server could not reach the receiving side. Check the address, or send it again later."
				};
			}
			_ => {}
		}
	}
	let class = match crate::queue::local_failure::parse(reason) {
		Some((enhanced, _)) => classify(enhanced.class * 100, &enhanced.to_string()).class,
		None => classify_reason(reason, !delayed).class,
	};
	match (delayed, class) {
		(false, FailureClass::InvalidAddress) => {
			"The address does not exist or cannot receive mail. Check the address, including the part after the @."
		}
		(false, FailureClass::MailboxFull) => {
			"The mailbox is full. Send it again later or reach the person another way."
		}
		(false, FailureClass::PolicyRejected) => {
			"The receiving side refused the message by its rules (sender authentication, reputation or content). Ask your mail administrator to check it."
		}
		(false, FailureClass::TooBig) => {
			"The message is larger than the receiving side accepts. Send it again smaller, for example without the large attachment."
		}
		(false, FailureClass::Other) => {
			"See the answer above for the details, or ask your mail administrator."
		}
		(true, FailureClass::InvalidAddress) => {
			"The receiving side does not accept the address for now."
		}
		(true, FailureClass::MailboxFull) => "The mailbox is full for now.",
		(true, FailureClass::PolicyRejected) => {
			"The receiving side is not accepting the message by its rules for now."
		}
		(true, FailureClass::TooBig) => {
			"The receiving side is not accepting a message of this size for now."
		}
		(true, FailureClass::Other) => "The delivery has not succeeded yet.",
	}
}

/// The schedule lines of a delay warning, each ending in CRLF: the next
/// attempt when there is one, that later attempts are spaced further apart,
/// and the earliest time this server stops trying.
pub(super) fn schedule(plan: &RetryPlan) -> String {
	let mut text = String::new();
	if let Some(next) = plan.next_attempt {
		text.push_str(&format!("Next attempt: {}.\r\n", clock::rfc5322(next)));
	}
	text.push_str("Later attempts are spaced further apart.\r\n");
	text.push_str(&format!(
		"If it is still not delivered, this server stops trying no earlier than {} and tells you.\r\n",
		clock::rfc5322(plan.give_up)
	));
	text
}
