//! Where a message goes: local mailboxes or the outbound spool.

use super::*;
use crate::smtp::sink::SubmitterId;
use crate::storage::spool::{Staging, StoreOptions};

/// How the message being routed reached this sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
	/// Mail from elsewhere, or a submission handled as it is accepted.
	Submitted,
	/// A report the server wrote.
	Report,
	/// A held submission at its release: the entry for its remote recipients
	/// is staged before the local copies and queued later by the caller, and
	/// a local copy already stored is not stored again.
	Released,
}

impl SplitDelivery {
	/// Queue `message` with `options`, writing next to `options.account` the
	/// identifier `submitter` says: the one the account holds now, or the one
	/// it held when the submission was accepted.
	pub(super) fn store_attributed(
		&self,
		message: &AcceptedMessage,
		id: uuid::Uuid,
		options: &StoreOptions<'_>,
		submitter: SubmitterId,
	) -> std::io::Result<uuid::Uuid> {
		let account_id = options.account.and_then(|account| submitter.of(account));
		self.outbound
			.store_stamped(message, id, options, account_id)
	}

	/// Stage or queue the entry for the recipients that leave the server.
	/// `message` holds those only.
	fn queue_remote(
		&self,
		mut message: AcceptedMessage,
		presigned: Option<Vec<u8>>,
		(queue_id, submitter, route): (uuid::Uuid, SubmitterId, Route),
		options: &StoreOptions<'_>,
	) -> Result<(), SinkError> {
		// With evidence the acceptance was recorded over the signed bytes
		// already: queue exactly those, never a second signature.
		match presigned {
			Some(signed) => message.data = signed,
			None => self.sign_outbound(&mut message),
		}
		self.queue_entry(&message, queue_id, options, submitter, route)
			.map_err(|error| SinkError::Unavailable(error.to_string()))
	}

	/// [`store_attributed`](Self::store_attributed), stopping at the staged
	/// entry for a release.
	pub(super) fn queue_entry(
		&self,
		message: &AcceptedMessage,
		id: uuid::Uuid,
		options: &StoreOptions<'_>,
		submitter: SubmitterId,
		route: Route,
	) -> std::io::Result<()> {
		if route != Route::Released {
			return self
				.store_attributed(message, id, options, submitter)
				.map(|_| ());
		}
		let account_id = options.account.and_then(|account| submitter.of(account));
		self.outbound
			.stage(Staging::Held, message, id, options, account_id)
	}

	/// Route `message`: local recipients to their mailboxes, the rest to the
	/// outbound spool under `queue_id`, DKIM-signed when a signer is set.
	/// `account` is the local account that submitted, when known, with the
	/// identifier its queue entries are written under; `extra` is
	/// the caller-supplied correlation map (the API may attach one).
	/// `presigned` is the exact outbound copy when the caller recorded
	/// evidence over it.
	pub(super) fn route_classed(
		&self,
		message: AcceptedMessage,
		queue_id: uuid::Uuid,
		account: Option<(&str, SubmitterId)>,
		extra: &BTreeMap<String, String>,
		class: (crate::evidence::MailClass, Option<u32>),
		presigned: Option<Vec<u8>>,
	) -> Result<(), SinkError> {
		self.route_reporting(
			message,
			(queue_id, account, extra),
			class,
			presigned,
			&mut None,
			Route::Submitted,
		)
	}

	/// [`route_classed`](Self::route_classed), telling `done` which
	/// recipients were delivered locally and whether a rule rejected them,
	/// as soon as that is so: a later failure does not undo it.
	pub(super) fn route_reporting(
		&self,
		message: AcceptedMessage,
		(queue_id, account, extra): (
			uuid::Uuid,
			Option<(&str, SubmitterId)>,
			&BTreeMap<String, String>,
		),
		(class, evidence): (crate::evidence::MailClass, Option<u32>),
		presigned: Option<Vec<u8>>,
		done: &mut Option<LocalDone>,
		route: Route,
	) -> Result<(), SinkError> {
		let (account, submitter) = match account {
			Some((name, submitter)) => (Some(name), submitter),
			None => (None, SubmitterId::Current),
		};
		let mut local = Vec::new();
		let mut remote = Vec::new();
		let mut srs_returns = Vec::new();
		// Whose webhook hears about what this delivery queues: the account
		// that authenticated, which the server resolved, never the envelope
		// sender, which the sender wrote.
		let owner =
			account.and_then(|name| crate::webhook::account_owner(&self.directory.current(), name));
		for recipient in &message.recipients {
			// An SRS-return address forwards the (bounce) message back to the
			// original sender it encodes.
			if let Some((original, hosted)) = self.srs_return(recipient) {
				srs_returns.push((original, hosted));
				continue;
			}
			// A report the server wrote may be addressed to a sender that another
			// server accepted with a long local part; a client's recipient keeps the
			// strict 64-octet limit.
			let parsed = if route == Route::Report {
				Address::parse_transport(recipient)
			} else {
				Address::parse(recipient)
			};
			let address = parsed.map_err(|_| {
				SinkError::Unavailable(format!("unparseable recipient {recipient}"))
			})?;
			match self.directory.current().resolve(&address) {
				// An account or a multi-target alias delivers locally; the alias
				// is expanded to its members by `LocalDelivery`.
				Resolution::Account(_) | Resolution::Alias(_) => local.push(recipient.clone()),
				Resolution::NotLocal => remote.push(recipient.clone()),
				// The session rejected unknown local users; drift here is
				// a logic error and the whole delivery fails closed.
				Resolution::UnknownUser => {
					return Err(self.directory.current().unresolved(
						&address,
						format!("recipient {recipient} no longer resolves"),
					));
				}
			}
		}

		// The acceptance was recorded before routing: the queue entry
		// only has to say so, so its outcomes are recorded too.
		let recorded = |_: &[u8]| Ok(());
		let remote_options = StoreOptions {
			account,
			extra,
			owner: owner.as_deref(),
			class,
			evidence: evidence.map(|_| &recorded as &dyn Fn(&[u8]) -> std::io::Result<()>),
			retain_days: evidence.unwrap_or(0),
		};
		let has_remote = !remote.is_empty();
		let mut presigned = presigned;
		// At a release the remote entry is staged first: whatever fails or
		// stops after a local copy is stored, the entry is already on disk.
		if route == Route::Released && has_remote {
			let outbound_message = AcceptedMessage {
				recipients: std::mem::take(&mut remote),
				..message.clone()
			};
			self.queue_remote(
				outbound_message,
				presigned.take(),
				(queue_id, submitter, route),
				&remote_options,
			)?;
		}

		if !local.is_empty() {
			let mailbox = message
				.mailbox
				.clone()
				.or_else(|| self.target_mailbox(&message));
			let local_message = AcceptedMessage {
				recipients: local,
				..message.clone()
			};
			// What the local delivery itself queues (a refusal, a full-mailbox
			// report, a vacation reply) belongs to the domain of the local
			// recipients the server resolved.
			let local_owner =
				crate::webhook::single_domain(local_message.recipients.iter().map(String::as_str));
			// What the local delivery queues carries the sender's attribution
			// and correlation map only when the sender and the local recipients
			// are one owner. Otherwise the owner of the recipients' webhook
			// would be handed another tenant's application ids and metadata.
			let no_extra = BTreeMap::new();
			let same_owner = owner == local_owner;
			let inherited_account = if same_owner { account } else { None };
			let inherited_extra = if same_owner { extra } else { &no_extra };
			let released = (route == Route::Released).then_some(queue_id);
			let stored = self
				.local
				.deliver_routed_as(&local_message, mailbox.as_deref(), released);
			let delivered = match stored {
				Ok(delivered) => delivered,
				Err(SinkError::MailboxFull(_)) if has_remote || !srs_returns.is_empty() => {
					crate::storage::delivery::Delivered {
						over_quota: local_message.recipients.clone(),
						refused: vec![crate::storage::delivery::Refusal {
							recipients: local_message.recipients.clone(),
							reason: None,
						}],
						..Default::default()
					}
				}
				Err(error) => return Err(error),
			};
			*done = Some(LocalDone {
				recipients: local_message.recipients.clone(),
				refused: delivered.refused.clone(),
			});
			// Notify the webhook for messages that actually landed: every recipient
			// except those that were not stored, by a rule of theirs or a full mailbox.
			if let Some(webhook) = &self.webhook {
				// Names the accepted message, so that its event keeps its id.
				let digest = crate::evidence::record::sha256(&local_message.data);
				for recipient in &local_message.recipients {
					if was_refused(&delivered.refused, recipient) {
						continue;
					}
					let webhook = webhook.clone();
					let event = Self::message_event(recipient, &local_message);
					tokio::spawn(async move { webhook.notify_received(&event, digest).await });
				}
			}
			// One failure report per reason, naming only the recipients that reason refused.
			for (reason, rejected) in
				rejections_by_reason(&delivered.refused, &local_message.recipients)
			{
				if let Some(metrics) = &self.metrics {
					metrics.sieve_rejected();
				}
				let hostname = local_message
					.recipients
					.first()
					.and_then(|r| r.rsplit_once('@'))
					.map(|(_, domain)| domain.to_string())
					.unwrap_or_else(|| "localhost".to_string());
				// Recipients with NOTIFY=NEVER (RFC 3461) get no failure DSN.
				let dsn_recipients: Vec<String> = rejected
					.into_iter()
					.filter(|r| !local_message.no_dsn.contains(r))
					.collect();
				if let Some(mut bounce) = (!dsn_recipients.is_empty())
					.then(|| {
						crate::queue::bounce::build(
							&hostname,
							&message.reverse_path,
							&dsn_recipients,
							&reason,
							&message.data,
							std::time::SystemTime::now(),
							self.identification.system_auto_submitted,
							self.identification.system_auto_response_suppress,
						)
					})
					.flatten()
				{
					self.sign_outbound(&mut bounce);
					self.store_attributed(
						&bounce,
						uuid::Uuid::now_v7(),
						&StoreOptions {
							account: inherited_account,
							extra: inherited_extra,
							owner: local_owner.as_deref(),
							class: crate::evidence::MailClass::Personal,
							evidence: None,
							retain_days: 0,
						},
						submitter,
					)
					.map_err(|error| SinkError::Unavailable(error.to_string()))?;
				}
			}
			let full: Vec<_> = delivered
				.over_quota
				.iter()
				.filter(|recipient| {
					!delivered.unanswered.contains(recipient)
						&& !local_message.no_dsn.contains(recipient)
						&& !local_message.recipients.iter().any(|original| {
							local_message.no_dsn.contains(original)
								&& Address::parse(original)
									.ok()
									.and_then(|address| {
										self.directory.current().final_recipients(&address)
									})
									.is_some_and(|finals| {
										finals.iter().any(|(_, address)| address == *recipient)
									})
						})
				})
				.cloned()
				.collect();
			let hostname = full
				.first()
				.and_then(|address| address.rsplit_once('@'))
				.map_or("localhost", |(_, domain)| domain);
			if !full.is_empty()
				&& let Some(report) = crate::queue::bounce::build(
					hostname,
					&message.reverse_path,
					&full,
					MAILBOX_FULL_REPLY,
					&message.data,
					std::time::SystemTime::now(),
					self.identification.system_auto_submitted,
					self.identification.system_auto_response_suppress,
				) {
				// A report failure does not repeat copies already delivered.
				if let Err(error) = self.store_report(report, local_owner.as_deref()) {
					tracing::warn!(%error, "mailbox-full report not queued");
				}
			}
			self.queue_redirects(&message, delivered.redirects)?;
			self.bounce_loops(&message, &delivered.looped)?;
			for mut reply in delivered.replies {
				self.sign_reply(&mut reply);
				self.store_attributed(
					&reply,
					uuid::Uuid::now_v7(),
					&StoreOptions {
						account: inherited_account,
						extra: inherited_extra,
						owner: local_owner.as_deref(),
						class: crate::evidence::MailClass::Personal,
						evidence: None,
						retain_days: 0,
					},
					submitter,
				)
				.map_err(|error| SinkError::Unavailable(error.to_string()))?;
				if let Some(metrics) = &self.metrics {
					metrics.vacation_sent();
				}
			}
		}
		// Forward SRS-return (bounce) messages back to the original senders.
		for (original, hosted) in srs_returns {
			// The copy keeps the REQUIRETLS requirement of the bounce, as a
			// forward keeps the one of the message it forwards.
			let returned = AcceptedMessage {
				reverse_path: message.reverse_path.clone(),
				recipients: vec![original],
				data: message.data.clone(),
				require_tls: message.require_tls,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			};
			// Owned by the authenticated account's domain when there is one,
			// else by the hosted domain whose secret verified the address.
			let returned_owner = owner.clone().or(hosted);
			// The account and the correlation map of the submission go with it
			// only when its owner is the entry's owner: a hosted domain that
			// took over an ownerless submission is not handed another
			// account's attribution or application ids.
			let no_extra = BTreeMap::new();
			let same_owner = owner == returned_owner;
			let options = StoreOptions {
				account: if same_owner { account } else { None },
				extra: if same_owner { extra } else { &no_extra },
				owner: returned_owner.as_deref(),
				class: crate::evidence::MailClass::Personal,
				evidence: None,
				retain_days: 0,
			};
			self.store_attributed(&returned, uuid::Uuid::now_v7(), &options, submitter)
				.map_err(|error| SinkError::Unavailable(error.to_string()))?;
		}
		if !remote.is_empty() {
			let outbound_message = AcceptedMessage {
				recipients: remote,
				..message
			};
			self.queue_remote(
				outbound_message,
				presigned,
				(queue_id, submitter, route),
				&remote_options,
			)?;
		}
		Ok(())
	}
}
