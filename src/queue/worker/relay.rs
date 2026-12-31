//! Delivery through the smarthost of a relay rule, and what keeps a queue
//! from trying refused credentials once per message.
//!
//! A relay that refuses `AUTH` is held for the backoff step (see
//! [`crate::queue::backoff`]): its recipients wait with no attempt counted.
//! Once the hold has run out, one session at a time finds out whether it
//! still refuses. The first refusal can come from as many sessions as were
//! already running. When that one session gets past `AUTH`, the hold is
//! over for every message that waits for the relay.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::Worker;
use super::attempt::{Route, Session};
use super::conversation::Conversation;
use crate::config::Transport;
use crate::queue::backoff::Hold;
use crate::queue::client::DeliveryError;
use crate::queue::destination::Destination;
use crate::storage::{RecipientState, RecipientStatus};

/// The relays a session is probing.
#[derive(Default)]
pub(super) struct Probes(Mutex<HashSet<Destination>>);

/// What one delivery attempt is finding out about a relay. It outlives the
/// session, so an attempt cut off at its time limit settles it too.
#[derive(Default)]
pub(super) struct Probing {
	/// The relay and the hold that ran out.
	found: Mutex<Option<(Destination, Hold)>>,
	/// Set by the session once it is past `AUTH` (see
	/// [`crate::queue::client::Trace::ready`]).
	pub(super) ready: Arc<AtomicBool>,
}

impl Probing {
	/// The session ended for a reason of its message alone: the hold stays
	/// run out, and the next message tries the relay at once.
	pub(super) fn not_the_relays(&self) {
		self.found.lock().unwrap_or_else(|e| e.into_inner()).take();
	}
}

/// The one probe of a relay. Cancellation and panic release it through Drop.
struct Probe<'a> {
	probes: &'a Probes,
	relay: Destination,
}

impl Probes {
	fn take(&self, relay: &Destination) -> Option<Probe<'_>> {
		let mut probing = self.0.lock().unwrap_or_else(|e| e.into_inner());
		probing.insert(relay.clone()).then(|| Probe {
			probes: self,
			relay: relay.clone(),
		})
	}
}

impl Drop for Probe<'_> {
	fn drop(&mut self) {
		let mut probing = self.probes.0.lock().unwrap_or_else(|e| e.into_inner());
		probing.remove(&self.relay);
	}
}

impl Worker {
	/// Run the conversation of `route` with the smarthost of `rule`.
	/// `tls_required` is what the message and the operator ask for, on top
	/// of what the rule asks.
	pub(super) async fn relay(
		&self,
		route: &Route<'_>,
		rule: &Transport,
		tls_required: bool,
	) -> Conversation {
		// host/port validated at config load.
		let host = rule.host.clone().unwrap_or_default();
		let relay = Destination::relay(&rule.hold_name());
		let now = self.now_epoch();
		// Only credentials are held, so a rule that logs in with none ignores
		// what an earlier one left.
		let refused = self.holds().recorded(&relay).cloned();
		let refused = refused.filter(|_| rule.username.is_some());
		// Held until the conversation ends.
		let _probe = match refused {
			None => None,
			Some(hold) => {
				let probe = match hold.until > now {
					true => None,
					false => self.relay_probes.take(&relay),
				};
				if probe.is_none() {
					let reason = DeliveryError::Transient(hold.reason);
					let mut waiting = Conversation::all(route.recipients, Some(host), reason);
					// A hold that ran out is being probed: wait for the first
					// step. A probe that succeeds makes these due before that.
					let step = crate::queue::backoff::step(&self.backoff_steps, 0);
					waiting.held_until = Some(hold.until.max(now.saturating_add(step.max(1))));
					waiting.auth_relay = Some(relay);
					return waiting;
				}
				if let Ok(mut found) = route.probing.found.lock() {
					*found = Some((relay.clone(), hold));
				}
				probe
			}
		};
		self.relay_session(route, rule, tls_required, &relay).await
	}

	/// Act on what the attempt found out about the relay it was trying again,
	/// however it ended.
	pub(super) fn settle_probe(&self, probing: &Probing, conversation: &mut Conversation) {
		let found = probing
			.found
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.take();
		let Some((relay, hold)) = found else {
			return;
		};
		if probing.ready.load(Ordering::SeqCst) {
			// The relay takes these credentials again.
			super::blocking::off_the_runtime(|| self.release_relay(&relay));
		} else if conversation.auth_relay.is_none() {
			conversation.auth_relay = Some(relay);
			conversation.kept_hold = Some(hold);
		}
	}

	/// One session with the smarthost of `rule`, held under `relay`.
	async fn relay_session(
		&self,
		route: &Route<'_>,
		rule: &Transport,
		tls_required: bool,
		relay: &Destination,
	) -> Conversation {
		let host = rule.host.clone().unwrap_or_default();
		let port = rule.port.unwrap_or(0);
		let proxy = rule.socks_proxy.as_deref();
		let connected =
			crate::queue::transport::relay_connect(&host, port, proxy, self.address_family).await;
		let stream = match connected {
			Ok(stream) => stream,
			// Nothing was said about the message: it is retried.
			Err(DeliveryError::Transient(reason) | DeliveryError::Permanent(reason)) => {
				let error = DeliveryError::Transient(reason);
				return Conversation::all(route.recipients, None, error);
			}
		};
		let auth = match (&rule.username, &rule.password) {
			(Some(user), Some(pass)) => Some((user.clone(), pass.clone())),
			_ => None,
		};
		// `tls = "starttls"` or `"implicit"` (one of them whenever AUTH is
		// configured) forces TLS, and so does what the message asks for: a
		// relay rule never lowers it. DANE does not apply to a configured
		// smarthost (RFC 7672 is keyed on the recipient's MX), so no TLSA
		// records here.
		let tls = rule.tls_mode();
		let session = Session {
			stream,
			server_name: host,
			auth,
			tls_required: tls != crate::config::RelayTls::Opportunistic || tls_required,
			dane: crate::dane::rrset::TlsaRrset::Absent,
			endpoints: None,
			relay: Some(relay.clone()),
			implicit_tls: tls == crate::config::RelayTls::Implicit,
		};
		self.attempt(route, session).await.0
	}

	/// Forget the hold of `relay` and make every recipient that waits for it
	/// due now.
	fn release_relay(&self, relay: &Destination) {
		self.holds().forget(relay);
		let now = self.now_epoch();
		let name = relay.as_str();
		let waits = |state: &RecipientState| {
			state.status == RecipientStatus::Pending && state.auth_relay.as_deref() == Some(name)
		};
		let ids = match self.spool.list() {
			Ok(ids) => ids,
			Err(error) => {
				tracing::warn!(%error, "cannot release the mail waiting for a relay");
				return;
			}
		};
		for id in ids {
			// Only entries with a recipient waiting for the relay are written.
			let waiting = self.spool.load_envelope(id).is_ok_and(|envelope| {
				envelope
					.recipients
					.iter()
					.any(|recipient| waits(&envelope.recipient_state(recipient)))
			});
			if !waiting {
				continue;
			}
			let edited = self.spool.update_envelope(id, |envelope| {
				for recipient in envelope.recipients.clone() {
					let mut state = envelope.recipient_state(&recipient);
					if !waits(&state) {
						continue;
					}
					state.auth_relay = None;
					state.throttled = 0;
					// A wait for the warm-up cap has its own end.
					if state.warmup.is_none() {
						state.next_attempt = now;
					}
					envelope.set_recipient_state(&recipient, state);
				}
				envelope.settle();
			});
			if let Err(error) = edited
				&& error.kind() != std::io::ErrorKind::NotFound
			{
				tracing::warn!(%id, %error, "cannot release a recipient waiting for a relay");
			}
		}
	}
}
