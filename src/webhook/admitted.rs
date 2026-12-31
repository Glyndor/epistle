//! An event that holds its places before anything runs for it.

use std::sync::Arc;
use std::task::Poll;

use uuid::Uuid;

use super::admission::{self, Slot};
use super::endpoint::{Attempt, Endpoint};
use super::waiting::{Event, Waiting};
use super::{Notification, Webhook, WebhookEvent, id};

/// The endpoints that had no place within their wait, so that a caller with
/// more events does not wait for them again.
#[derive(Default)]
pub(crate) struct GivenUp(Vec<Arc<Endpoint>>);

/// The first attempts one event was admitted to, one per endpoint that had a
/// place. Dropped unsent, each counts as failed.
pub(crate) struct Admitted {
	event_id: Uuid,
	body: Vec<u8>,
	posts: Vec<(Arc<Endpoint>, Slot, Waiting)>,
}

impl Webhook {
	/// Take the places for the first attempts at `event` without waiting: an
	/// endpoint with none free loses the event, counted as failed.
	pub(super) fn admit_as(
		&self,
		domain: Option<&str>,
		event_id: Uuid,
		event: &WebhookEvent,
	) -> Admitted {
		let places = self.endpoints_for(domain).into_iter().map(|endpoint| {
			let slot = endpoint.first.take();
			(endpoint, slot)
		});
		let (admitted, full) = self.hold(event_id, event, places.collect());
		if full > 0 {
			tracing::warn!(%event_id, "webhook event dropped: too many first attempts in flight");
		}
		admitted
	}

	/// [`Webhook::admit_as`] that waits for a place instead of losing the
	/// event at once, under the id the event itself carries. The places of
	/// every endpoint of the event are taken at once, each wait bounded by
	/// `wait`: an endpoint with no free place loses its own copy and never
	/// holds back another endpoint. An endpoint in `given_up` is not waited
	/// for, its place is only tried; one that runs out of its wait joins it.
	pub(crate) async fn admit_in_turn(
		&self,
		domain: Option<&str>,
		event: &WebhookEvent,
		wait: std::time::Duration,
		given_up: &mut GivenUp,
	) -> Admitted {
		let mut places = Vec::new();
		// The waits are polled here, not spawned: a runtime that is closing
		// cancels what is spawned on it, and a cancelled wait would take its
		// endpoint out of the count.
		let mut waits = Vec::new();
		for endpoint in self.endpoints_for(domain) {
			if given_up.0.iter().any(|past| Arc::ptr_eq(past, &endpoint)) {
				let slot = endpoint.first.take();
				places.push((endpoint, slot));
				continue;
			}
			waits.push(Box::pin(async move {
				let first = endpoint.first.clone();
				let slot = tokio::time::timeout(wait, first.wait())
					.await
					.ok()
					.flatten();
				(endpoint, slot)
			}));
		}
		std::future::poll_fn(|context| {
			waits.retain_mut(|waiting| match waiting.as_mut().poll(context) {
				Poll::Ready((endpoint, slot)) => {
					if slot.is_none() {
						given_up.0.push(Arc::clone(&endpoint));
					}
					places.push((endpoint, slot));
					false
				}
				Poll::Pending => true,
			});
			if waits.is_empty() {
				Poll::Ready(())
			} else {
				Poll::Pending
			}
		})
		.await;
		let (admitted, full) = self.hold(id::of(event), event, places);
		if full > 0 {
			tracing::warn!(
				endpoints = full,
				"webhook event dropped: no place for a first attempt in time"
			);
		}
		admitted
	}

	/// The admitted attempts at one event, and how many endpoints had no
	/// place for it.
	fn hold(
		&self,
		event_id: Uuid,
		event: &WebhookEvent,
		places: Vec<(Arc<Endpoint>, Option<Slot>)>,
	) -> (Admitted, usize) {
		let mut full = 0;
		let mut admitted = Admitted {
			event_id,
			body: Vec::new(),
			posts: Vec::new(),
		};
		if places.is_empty() {
			return (admitted, full);
		}
		let notification = Notification { event_id, event };
		match serde_json::to_vec(&notification) {
			Ok(body) => admitted.body = body,
			Err(error) => {
				tracing::warn!(%error, "webhook payload serialization failed");
				return (admitted, full);
			}
		}
		let counted = Event::new(self.metrics.clone(), event_id, places.len());
		for (endpoint, slot) in places {
			// Dropped unsettled, as at a stop, it counts as failed.
			let waiting = Waiting::new(Arc::clone(&counted));
			// A full admission drops the event for this endpoint alone.
			let Some(slot) = slot else {
				full += 1;
				waiting.settle(false);
				continue;
			};
			admitted.posts.push((endpoint, slot, waiting));
		}
		(admitted, full)
	}
}

impl Admitted {
	/// Make the admitted attempts, side by side: a receiver that is slow to
	/// answer delays no other. With `retry_later` unset, a failure that a
	/// later attempt may cure is not retried.
	pub(crate) async fn send(self, retry_later: bool) {
		let Admitted {
			event_id,
			body,
			posts: admitted,
		} = self;
		let mut posts = tokio::task::JoinSet::new();
		for (endpoint, slot, waiting) in admitted {
			let body = body.clone();
			posts.spawn(async move {
				// Held by the task until its one attempt has been answered.
				let _slot = slot;
				// An answer that ends the event counts it here: a result that
				// nobody collects, as at a stop, must not count it again.
				let attempt = endpoint.post_once(body).await;
				match attempt {
					Attempt::Sent => {
						waiting.settle(true);
						None
					}
					Attempt::Final(reason) => {
						tracing::warn!(%reason, attempts = 1, "webhook delivery given up");
						waiting.settle(false);
						None
					}
					Attempt::Transient(reason) => Some((endpoint, reason, waiting)),
				}
			});
		}
		while let Some(posted) = posts.join_next().await {
			match posted {
				Ok(None) => {}
				Ok(Some((endpoint, reason, waiting))) if retry_later => {
					tracing::debug!(%reason, attempts = 1, "webhook attempt failed, retrying");
					admission::retry_later_on(endpoint, body.clone(), reason, waiting);
				}
				Ok(Some((_, reason, waiting))) => {
					tracing::warn!(%event_id, %reason, attempts = 1, "webhook delivery failed, not retried by this command");
					waiting.settle(false);
				}
				Err(_) => tracing::warn!("a webhook post did not finish"),
			}
		}
	}
}
