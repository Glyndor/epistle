//! Name resolution for a plain `http` LLM endpoint. The key and the text go in
//! clear to it, so only the addresses the webhook rule allows are connected to.

use std::net::SocketAddr;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::config::is_operator_network;

/// The error a plain endpoint's name resolves to nothing it may use.
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Hands back the addresses of the host name that a plain `http` endpoint may
/// reach: loopback, and the operator's own network when the operator allowed
/// it. Any other address is dropped, so a name that starts to answer with one
/// is not sent the key.
pub(super) struct PlainResolver {
	/// Whether a private address is allowed.
	pub(super) allow_private: bool,
}

impl Resolve for PlainResolver {
	fn resolve(&self, name: Name) -> Resolving {
		let allow_private = self.allow_private;
		let host = name.as_str().to_string();
		Box::pin(async move {
			let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
				.await
				.map_err(|error| Box::new(error) as BoxError)?
				.collect();
			let kept: Vec<SocketAddr> = found
				.into_iter()
				.filter(|address| {
					let ip = address.ip().to_canonical();
					ip.is_loopback() || (allow_private && is_operator_network(ip))
				})
				.collect();
			if kept.is_empty() {
				return Err(Box::new(std::io::Error::other(format!(
					"{host} names no address a plain http endpoint may use"
				))) as BoxError);
			}
			Ok(Box::new(kept.into_iter()) as Addrs)
		})
	}
}

#[cfg(test)]
mod tests;
