//! One SMTP conversation with the exchanger (or smarthost) of one recipient
//! domain, and the answer it gives for each recipient.

use super::Worker;
use super::attempt::Route;
use super::relay::Probing;
use crate::queue::backoff::Hold;
use crate::queue::client::{DeliveryError, RecipientResult};
use crate::queue::destination::Destination;
use crate::queue::limits::MAX_EXCHANGERS;
use crate::queue::resolver::trail::{self, Trail};
use crate::queue::tls_outcome::{STS_POLICY_FETCH_ERROR, TlsOutcome};
use crate::storage::SpoolEntry;
use crate::storage::delivery_log::AddressAttempt;
use crate::tlsrpt::sessions::Attempt;

/// What one conversation decided for the recipients it carried.
pub(super) struct Conversation {
	/// The host that answered, when a connection got that far.
	pub(super) remote: Option<String>,
	/// One answer per recipient.
	pub(super) results: Vec<RecipientResult>,
	/// A slow-down reply from an exchanger tried before the one that gave
	/// these results: that exchanger, and its reply.
	pub(super) slowed: Option<(String, String)>,
	/// Set when no exchanger was spoken to because each one reached was on
	/// hold: the recipients wait until then, with no attempt counted.
	pub(super) held_until: Option<u64>,
	/// The recipients left waiting for the warm-up cap of their group
	/// (see [`super::warmup`]): they were not attempted.
	pub(super) capped: Option<super::warmup::Capped>,
	/// How the message was handed over, for the evidence of delivered
	/// recipients.
	pub(super) facts: crate::queue::client::SessionFacts,
	/// The recipients the remote answered for themselves (see
	/// [`crate::queue::client::Trace::answered`]): only a refusal among them
	/// may put an address on the suppression list.
	pub(super) answered: Vec<String>,
	/// The relay that refused `AUTH`, or, with `held_until`, the one whose
	/// hold the recipients wait for.
	pub(super) auth_relay: Option<Destination>,
	/// The hold of `auth_relay` to arm again: the session that tried it ended
	/// before `AUTH` was answered. It waits the same step once more, from
	/// now, with its count and its reply.
	pub(super) kept_hold: Option<Hold>,
	/// The addresses tried, for the delivery log.
	pub(super) addresses: Vec<AddressAttempt>,
}

impl Conversation {
	/// Whether the remote accepted the message for any recipient.
	pub(super) fn delivered(&self) -> bool {
		self.results.iter().any(|(_, result)| result.is_ok())
	}

	/// The recipients a `452 4.5.3` left for another transaction, when the
	/// remote took others in this one: they go out again at once and are
	/// not failures. Without any recipient taken, a 452 is an ordinary
	/// deferral, so a remote that takes none cannot loop the queue.
	pub(super) fn retry_now(&self) -> Vec<String> {
		if !self.delivered() {
			return Vec::new();
		}
		self.results
			.iter()
			.filter(|(_, result)| {
				matches!(result, Err(DeliveryError::Transient(reason))
					if crate::queue::backoff::too_many_recipients(reason))
			})
			.map(|(recipient, _)| recipient.clone())
			.collect()
	}

	/// The exchanger that asked the queue to slow down (when the
	/// conversation got as far as one), from this exchanger or an earlier
	/// one, and its reply.
	pub(super) fn throttled_by(&self) -> Option<(Option<&str>, &str)> {
		self.results
			.iter()
			.find_map(|(_, result)| match result {
				Err(DeliveryError::Transient(reason))
					if crate::queue::backoff::throttled(reason) =>
				{
					Some((self.remote.as_deref(), reason.as_str()))
				}
				_ => None,
			})
			.or(self
				.slowed
				.as_ref()
				.map(|(host, reason)| (Some(host.as_str()), reason.as_str())))
	}

	/// The same answer for every recipient: the conversation never reached
	/// the point where recipients are answered one by one.
	pub(super) fn all(recipients: &[String], remote: Option<String>, error: DeliveryError) -> Self {
		Conversation {
			remote,
			results: recipients
				.iter()
				.map(|recipient| (recipient.clone(), Err(error.clone())))
				.collect(),
			slowed: None,
			held_until: None,
			capped: None,
			facts: Default::default(),
			answered: Vec::new(),
			auth_relay: None,
			kept_hold: None,
			addresses: Vec::new(),
		}
	}
}

impl Worker {
	/// Route and run the conversation for `recipients`, all in `domain`,
	/// within [`crate::queue::timeouts::ATTEMPT`] for every exchanger and
	/// every step together. Past it the recipients are deferred like after
	/// any other timeout, and the slot is free again, unless the whole
	/// message is already with the remote: its reply is then awaited for as
	/// long as the client's own limits on it allow, so a remote that did
	/// accept it is never sent a second copy.
	pub(super) async fn converse(
		&self,
		entry: &SpoolEntry,
		domain: &str,
		recipients: &[String],
	) -> Conversation {
		let limit = self.attempt_limit;
		let sent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
		let probing = Probing::default();
		let addresses = Trail::default();
		let mut talk = Box::pin(trail::keeping(
			std::sync::Arc::clone(&addresses),
			self.route(entry, domain, recipients, &sent, &probing),
		));
		let mut conversation = match tokio::time::timeout(limit, &mut talk).await {
			Ok(conversation) => conversation,
			Err(_) if sent.load(std::sync::atomic::Ordering::SeqCst) => (&mut talk).await,
			Err(_) => Conversation::all(
				recipients,
				None,
				DeliveryError::Transient(format!(
					"delivery attempt timed out after {}s",
					limit.as_secs()
				)),
			),
		};
		// A conversation cut by the limit records, as it is dropped, the
		// address it was still waiting for.
		drop(talk);
		self.settle_probe(&probing, &mut conversation);
		let mut tried = addresses
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		conversation.addresses = std::mem::take(&mut *tried);
		conversation
	}

	/// Route and run the conversation for `recipients`, all in `domain`.
	async fn route(
		&self,
		entry: &SpoolEntry,
		domain: &str,
		recipients: &[String],
		sent: &std::sync::Arc<std::sync::atomic::AtomicBool>,
		probing: &Probing,
	) -> Conversation {
		// MTA-STS: an enforce policy constrains MX choice and mandates TLS.
		// A testing-mode policy is kept for TLS-RPT, which reports on it.
		let mut sts_invalid = false;
		let mut sts_fetch_error: Option<&'static str> = None;
		let fetched = match &self.mta_sts {
			Some((store, dns)) => match store.policy(dns.as_ref(), domain).await {
				Ok(policy) => policy,
				// No policy could be fetched and none is cached: deliver as
				// though the domain published none (RFC 8461 section 3.3).
				Err(crate::mtasts::PolicyError::Temporary(reason)) => {
					tracing::warn!(%domain, %reason, "MTA-STS policy unavailable; delivering without it");
					sts_fetch_error = Some(STS_POLICY_FETCH_ERROR);
					None
				}
				// Malformed/absent policies fall back to opportunistic.
				Err(error) => {
					sts_invalid = matches!(error, crate::mtasts::PolicyError::Malformed(_));
					None
				}
			},
			None => None,
		};
		// RFC 8460 §4.3: when the policy fetch fails, the receiving domain
		// must see the failure in the next aggregate report. We do not have
		// the connecting MX yet, so the journal line carries empty fields;
		// the report groups by result-type and is still actionable.
		if let (Some(reason), Some(dir)) = (sts_fetch_error, self.tlsrpt_dir.as_ref()) {
			let attempt = Attempt {
				policy_domain: domain,
				mx_host: "",
				sts: None,
				sts_invalid: false,
				sts_fetch_failed: true,
				dane: false,
				local_ip: None,
				peer_ip: None,
			};
			crate::tlsrpt::sessions::record(
				dir,
				self.now_epoch(),
				&attempt,
				TlsOutcome::Failure(reason),
			);
		}
		let policy = fetched
			.clone()
			.filter(|policy| policy.mode == crate::mtasts::Mode::Enforce);
		// TLS-Required: No from one of our senders sets the recipient's
		// policy aside (RFC 8689 section 3), unless REQUIRETLS asks for the
		// opposite on the same message.
		let tls_optional =
			!entry.envelope.require_tls && crate::queue::tls_required::optional(&entry.data);
		let policy = match policy {
			Some(_) if tls_optional => {
				tracing::info!(%domain, "TLS-Required: No; not enforcing the MTA-STS policy");
				None
			}
			policy => policy,
		};
		let route = Route {
			entry,
			domain,
			recipients,
			fetched: fetched.as_ref(),
			sts_invalid,
			tls_optional,
			// MTA-STS enforce or a sender's REQUIRETLS both mandate
			// verified TLS.
			require_tls: policy.is_some() || entry.envelope.require_tls,
			sent,
			probing,
		};

		// Route this delivery: a configured transport (relay/fail) or direct.
		let sender_account = entry
			.envelope
			.reverse_path
			.rsplit_once('@')
			.map(|(local, _)| local)
			.filter(|local| !local.is_empty());
		match crate::config::select_transport(&self.transports, sender_account, domain) {
			Some(rule) if rule.kind == crate::config::TransportKind::Fail => Conversation::all(
				recipients,
				None,
				DeliveryError::Permanent(format!("transport policy rejects {domain}")),
			),
			Some(rule) if rule.kind == crate::config::TransportKind::Relay => {
				// A REQUIRETLS message keeps its requirement: a relay rule
				// never lowers it.
				let tls_required = entry.envelope.require_tls;
				self.relay(&route, rule, tls_required).await
			}
			// Direct (no rule, or kind = direct): MX delivery.
			_ => self.exchange(&route, policy.as_ref()).await,
		}
	}

	/// Deliver through the exchangers of the domain, in preference order:
	/// one that turns the session away before the mail transaction begins
	/// is passed over for the next (RFC 5321 section 5.1), up to
	/// [`MAX_EXCHANGERS`] of them whatever the connector offers. The policy
	/// limits which exchangers may be contacted, and DANE applies to each
	/// host on its own.
	async fn exchange(
		&self,
		route: &Route<'_>,
		policy: Option<&crate::mtasts::Policy>,
	) -> Conversation {
		let mut tried: Vec<String> = Vec::new();
		let mut last: Option<Conversation> = None;
		let mut slowed: Option<(String, String)> = None;
		let now = self.now_epoch();
		let mut held: Option<Conversation> = None;
		// The receiver group of the exchanger that answers is the queue its
		// provider is judged by, so the group's own limit is applied where
		// the connection is opened, and not when the conversation is
		// claimed: the group is only known there.
		let group_admission = super::claims::GroupAdmission::default();
		loop {
			if tried.len() >= MAX_EXCHANGERS {
				let mut conversation = last.or(held).unwrap_or_else(|| {
					let reason = format!("no further exchanger for {}", route.domain);
					Conversation::all(route.recipients, None, DeliveryError::Transient(reason))
				});
				conversation.slowed = conversation.slowed.take().or(slowed);
				return conversation;
			}
			// A host on hold, or whose receiver group is at its warm-up
			// cap, or at its own limit, is not even connected to. A provider
			// rate limit and the group's limit both have to admit it: the
			// stricter wins.
			let admission = super::provider::Admission::default();
			let on_hold = |host: &str| {
				let held = self
					.holds()
					.held(&Destination::exchanger(host), now)
					.is_some();
				held || self.host_closed(&route.entry.envelope, host, now).is_some()
					|| admission.held(self, host, self.now_epoch())
					|| group_admission.blocked(self, host, now)
			};
			let connection = match self
				.connector
				.connect_skipping(route.domain, policy, &tried, &on_hold)
				.await
			{
				Ok(connection) => connection,
				// No exchanger left: the last answer stands.
				Err(error) => {
					let mut conversation = last
						.or(held)
						.unwrap_or_else(|| Conversation::all(route.recipients, None, error));
					conversation.slowed = conversation.slowed.take().or(slowed);
					return conversation;
				}
			};
			tried.push(connection.host.clone());
			// An exchanger on hold (its provider asked to slow down for
			// another of its domains) is left before a word is said.
			let exchanger = Destination::exchanger(&connection.host);
			let hold = {
				let holds = self.holds();
				holds
					.held(&exchanger, now)
					.or_else(|| holds.provider_held(&connection.host, now))
					.cloned()
			};
			// A host whose receiver group is at its warm-up cap is left
			// before a word is said: its recipients wait for the cap.
			if hold.is_none()
				&& let Some((group, until)) =
					self.host_closed(&route.entry.envelope, &connection.host, now)
			{
				let mut capped = Conversation::capped(route.recipients, group, until);
				capped.slowed = slowed;
				return capped;
			}
			// A host named without a connection was on hold when asked for,
			// and stays passed over even should its hold just have ended.
			let hold = hold.or_else(|| {
				(!connection.opened).then(|| match group_admission.busy() {
					Some((group, until)) => crate::queue::backoff::Hold {
						until,
						deferrals: 0,
						reason: format!("the {group} group is at its limit"),
					},
					None => crate::queue::backoff::Hold {
						until: now.saturating_add(1),
						deferrals: 0,
						reason: "slowing down".to_string(),
					},
				})
			});
			if let Some(hold) = hold {
				let reason = format!("{} is on hold: {}", connection.host, hold.reason);
				// The host is kept with the recipients, so that releasing its
				// hold by command frees them too.
				let mut waiting = Conversation::all(
					route.recipients,
					Some(connection.host.clone()),
					DeliveryError::Transient(reason),
				);
				let until = held
					.and_then(|earlier| earlier.held_until)
					.map_or(hold.until, |earlier| earlier.min(hold.until));
				waiting.held_until = Some(until);
				held = Some(waiting);
				continue;
			}
			let admitted = self.admit(route, &connection.host, now);
			let granted = admitted.map_or(route.recipients.len(), |(_, granted, _)| granted);
			if let Some((group, 0, until)) = admitted {
				let mut capped = Conversation::capped(route.recipients, group, until);
				capped.slowed = slowed;
				return capped;
			}
			let going = Route {
				recipients: &route.recipients[..granted],
				..*route
			};
			let (mut conversation, next) = self.attempt_direct(&going, connection).await;
			// The recipients the remote left for another transaction give
			// their grant back now: the retry takes its own, so the cap is
			// not charged twice for the same recipient.
			if let Some((group, _, _)) = admitted
				&& !conversation.retry_now().is_empty()
			{
				self.give_back_granted(
					&route.entry.envelope,
					group,
					conversation.retry_now().len(),
					now,
				);
			}
			if let Some((group, _, until)) = admitted {
				// Only a session that ended before the mail transaction
				// began offered nothing: once MAIL is sent, recipients are
				// offered and the message may be written out, whatever
				// the remote then answers or fails to.
				if next {
					self.give_back_unoffered(&route.entry.envelope, group, &conversation, now);
				}
				conversation.add_capped(&route.recipients[granted..], group, until);
			}
			// A provider rate limit applies across its MXs: do not try another
			// host in the same attempt. Publish the pause before dropping the
			// connection slot so another pass cannot race past this reply.
			let provider_pause = conversation.throttled_by().is_some_and(|(_, reason)| {
				crate::queue::reply::provider_cause(reason).is_some_and(|cause| cause.pauses())
			});
			if provider_pause {
				if let Some(slow) = self.slow_down(route.entry, &conversation, self.now_epoch()) {
					self.remember_slow(&slow);
				}
				return conversation;
			}
			if !next {
				let mut conversation = conversation;
				conversation.slowed = slowed;
				return conversation;
			}
			slowed = slowed.or_else(|| {
				conversation.throttled_by().map(|(host, reason)| {
					(host.unwrap_or_default().to_string(), reason.to_string())
				})
			});
			last = Some(conversation);
		}
	}
}

/// What follows from a conversation a destination asked to slow down, or a
/// relay refused to authenticate.
pub(super) struct SlowDown {
	/// The recipient domain, or the relay that refused `AUTH`.
	pub(super) domain: Destination,
	/// The exchanger that asked, when the conversation reached one.
	pub(super) host: Option<String>,
	/// When its recipients are due again.
	pub(super) until: u64,
	/// Their slow-down deferrals in a row, this one included.
	pub(super) deferrals: u32,
	/// The reply that asked.
	pub(super) reason: String,
}

impl Worker {
	/// How `conversation` asked to slow down, if it did: its recipients
	/// wait for the step after the most deferrals in a row of any of them,
	/// of the domain, or of the exchanger. A deferral while the destination
	/// is still on hold (another conversation of the same burst) keeps that
	/// hold instead of growing it.
	pub(super) fn slow_down(
		&self,
		entry: &SpoolEntry,
		conversation: &Conversation,
		now: u64,
	) -> Option<SlowDown> {
		if conversation.held_until.is_some() {
			return None;
		}
		if let (Some(relay), Some(hold)) = (&conversation.auth_relay, &conversation.kept_hold) {
			// Nothing new was said about the credentials: the same step of
			// the backoff runs again, with the reply that set it.
			let behind = hold.deferrals.saturating_sub(1);
			let wait = crate::queue::backoff::step(&self.backoff_steps, behind);
			return Some(SlowDown {
				domain: relay.clone(),
				host: None,
				until: now.saturating_add(wait),
				deferrals: hold.deferrals,
				reason: hold.reason.clone(),
			});
		}
		let (domain, host, reason) = match &conversation.auth_relay {
			Some(relay) => {
				let reason = conversation
					.results
					.iter()
					.find_map(|(_, result)| match result {
						Err(DeliveryError::Transient(reason)) => Some(reason.as_str()),
						_ => None,
					})?;
				(relay.clone(), None, reason)
			}
			None => {
				let (host, reason) = conversation.throttled_by()?;
				let (first, _) = conversation.results.first()?;
				(Destination::of_recipient(first), host, reason)
			}
		};
		let host = host.filter(|host| !host.is_empty()).map(str::to_string);
		let exchanger = host.as_deref().map(Destination::exchanger);
		let holds = self.holds();
		let own = conversation
			.results
			.iter()
			.map(|(recipient, _)| entry.envelope.recipient_state(recipient).throttled)
			.max()
			.unwrap_or(0);
		let keys = std::iter::once(&domain).chain(exchanger.as_ref());
		let running = keys
			.clone()
			.filter_map(|key| holds.held(key, now))
			.max_by_key(|hold| hold.until)
			.map(|hold| (hold.until, hold.deferrals));
		let behind = keys.map(|key| holds.deferrals(key)).fold(own, u32::max);
		let (mut until, deferrals) = running.unwrap_or_else(|| {
			let wait = crate::queue::backoff::step(&self.backoff_steps, behind);
			(now.saturating_add(wait), behind.saturating_add(1))
		});
		if crate::queue::reply::provider_cause(reason).is_some_and(|cause| cause.pauses()) {
			until = until.max(now.saturating_add(self.provider_pause_secs));
		}
		Some(SlowDown {
			domain,
			host,
			until,
			deferrals: deferrals.max(own.saturating_add(1)),
			reason: super::provider::hold_reason(reason),
		})
	}
}
