//! What the routing sink queues on behalf of a local delivery: the copies
//! a forward or a Sieve redirect sends onward, and the 5.4.6 bounce for a
//! delivery refused as a forwarding loop. Kept apart from
//! `src/storage/routing/mod.rs`, which decides which recipients are local
//! at all.

use crate::queue::bounce::{ReportRecipient, build_failed};
use crate::smtp::address::Address;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::SinkError;

use super::SplitDelivery;
use crate::storage::delivery::{Redirect, forwarded_copy};

/// The domain of an address, or the empty string for one without `@`.
fn domain_of(address: &str) -> &str {
	address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

impl SplitDelivery {
	/// Queue every redirect of `message`, preserving the (non-null)
	/// original sender behind SRS when it is on. Each copy names the
	/// address whose delivery forwarded it in `Delivered-To`, so a copy
	/// that comes back is recognised, and is ARC-sealed over that field.
	pub(super) fn queue_redirects(
		&self,
		message: &AcceptedMessage,
		redirects: Vec<Redirect>,
	) -> Result<(), SinkError> {
		for redirect in redirects {
			let data = forwarded_copy(&redirect.delivered_to, &message.data);
			let data = match self.arc_seal(&data) {
				Some(arc_headers) => [arc_headers.into_bytes(), data].concat(),
				None => data,
			};
			let redirect_from = redirect.delivered_to.clone();
			let forwarded = AcceptedMessage {
				reverse_path: self
					.forward_sender(&message.reverse_path, domain_of(&redirect.delivered_to)),
				recipients: vec![redirect.to],
				data,
				require_tls: message.require_tls,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			};
			// An SRS sender the strict transport parser refuses could not be returned
			// to, so the forward is reported back instead of queued. A sender that SRS
			// left alone (or none) is forwarded as before.
			if forwarded.reverse_path != message.reverse_path
				&& Address::parse_transport(&forwarded.reverse_path).is_err()
			{
				self.refuse_unreturnable_forward(
					message,
					&redirect_from,
					&forwarded.recipients[0],
				)?;
				continue;
			}
			self.store_outbound(
				&forwarded,
				crate::webhook::single_domain([redirect_from.as_str()]).as_deref(),
			)?;
			if let Some(metrics) = &self.metrics {
				metrics.forwarded();
			}
		}
		Ok(())
	}

	/// Report to the sender of `message` that its forward to `recipient`, made by
	/// the account behind `forwarder`, is not sent: its SRS sender would exceed the
	/// address length limit.
	fn refuse_unreturnable_forward(
		&self,
		message: &AcceptedMessage,
		forwarder: &str,
		recipient: &str,
	) -> Result<(), SinkError> {
		let directory = self.directory.current();
		if message.no_dsn.iter().any(|original| {
			original == forwarder
				|| Address::parse(original)
					.ok()
					.and_then(|address| directory.final_recipients(&address))
					.is_some_and(|finals| finals.iter().any(|(_, address)| address == forwarder))
		}) {
			return Ok(());
		}
		let refused = ReportRecipient::new(
			recipient,
			"550 5.6.0 the rewritten sender would exceed the address length limit",
		);
		match build_failed(
			domain_of(forwarder),
			&message.reverse_path,
			&[refused],
			&message.data,
			std::time::SystemTime::now(),
			self.identification.system_auto_submitted,
			self.identification.system_auto_response_suppress,
		) {
			Some(report) => self.store_report(
				report,
				crate::webhook::single_domain([forwarder]).as_deref(),
			),
			None => Ok(()),
		}
	}

	/// Bounce `message` to its sender for every address in `looped` with
	/// `554 5.4.6`, the same status the SMTP hop limit refuses a loop with.
	/// A bounce (null sender) gets nothing back, and neither does an
	/// address that asked for no failure notice.
	pub(super) fn bounce_loops(
		&self,
		message: &AcceptedMessage,
		looped: &[String],
	) -> Result<(), SinkError> {
		let recipients: Vec<ReportRecipient> = looped
			.iter()
			.inspect(|_| {
				if let Some(metrics) = &self.metrics {
					metrics.rejected(crate::metrics::RejectReason::Loop);
				}
			})
			.filter(|address| !message.no_dsn.contains(address))
			.map(|address| {
				tracing::info!("refusing a message that loops through a forward");
				ReportRecipient::new(
					address,
					&format!("554 5.4.6 mail forwarding loop for {address}"),
				)
			})
			.collect();
		let hostname = looped
			.first()
			.and_then(|address| address.rsplit_once('@'))
			.map_or("localhost", |(_, domain)| domain);
		if recipients.is_empty() {
			return Ok(());
		}
		match build_failed(
			hostname,
			&message.reverse_path,
			&recipients,
			&message.data,
			std::time::SystemTime::now(),
			self.identification.system_auto_submitted,
			self.identification.system_auto_response_suppress,
		) {
			Some(bounce) => self.store_report(
				bounce,
				crate::webhook::single_domain(looped.iter().map(String::as_str)).as_deref(),
			),
			None => Ok(()),
		}
	}
}
