//! The reputation a delivered or refused message is counted under: the
//! identity the server verified for its sender, and how the outcome is
//! counted. What is counted is set out in `docs/configuration.md`.

use std::net::IpAddr;

use crate::antispam::reputation::{
	Outcome, Scope, is_shared, observe_in_background, source_network,
};
use crate::smtp::session::AcceptedMessage;

use super::Server;

/// The identity an unauthenticated message is screened and counted under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::smtp::server) struct Subject {
	/// `Domain`, or `Sender` for a domain listed in `reputation_shared_domains`.
	pub(in crate::smtp::server) scope: Scope,
	/// The domain or the full sender address, lower case.
	pub(in crate::smtp::server) value: String,
	/// The envelope address, lower case: noted as a sender of its domain.
	pub(in crate::smtp::server) sender: String,
	/// The source network of the connection, which caps spam observations.
	/// `None` when the connection has no address to cap by.
	pub(in crate::smtp::server) network: Option<String>,
}

impl Server {
	/// The identity of `message`, whose sender the server verified as the
	/// domain `verified`. A shared domain is kept per full sender address.
	pub(in crate::smtp::server) fn reputation_subject(
		&self,
		message: &AcceptedMessage,
		verified: &str,
		peer: Option<IpAddr>,
	) -> Subject {
		let address = message.reverse_path.to_ascii_lowercase();
		let (scope, value) =
			if address.contains('@') && is_shared(&self.inbound.reputation_shared, verified) {
				(Scope::Sender, address.clone())
			} else {
				(Scope::Domain, verified.to_string())
			};
		Subject {
			scope,
			value,
			sender: address,
			network: peer.map(source_network),
		}
	}

	/// Count one outcome for `subject` on a task of its own, so that
	/// recording never delays the reply. A spam outcome needs the source
	/// network the cap is kept by. Nothing is counted when reputation is off.
	pub(in crate::smtp::server) fn count_reputation(&self, subject: Option<&Subject>, spam: bool) {
		let (Some(pool), Some(subject)) = (&self.reputation, subject) else {
			return;
		};
		let outcome = match (spam, &subject.network) {
			(false, _) => Outcome::Ham,
			(true, Some(network)) => Outcome::Spam {
				network: network.clone(),
			},
			(true, None) => return,
		};
		observe_in_background(
			pool.clone(),
			self.inbound.reputation_half_life_days,
			subject.scope,
			subject.value.clone(),
			outcome,
			subject.sender.clone(),
		);
	}
}
