//! The one way to name a destination of the outbound queue.
//!
//! A recipient domain, an exchanger host and a relay are destinations of
//! three kinds, kept apart even when their names are equal (a domain `mx.example.net`
//! and the exchanger `mx.example.net` of another domain hold separately).
//! Within a kind, a hold, a fair share or a listing must never see the same
//! one under two spellings (`Example.COM.` and `example.com`, a Unicode
//! name and its A-label). [`Destination`] can only be built through one
//! private function that every constructor calls, so every key in the
//! queue is normalised the same way: IDNA to ASCII, lower case, without the
//! trailing dot.

use std::fmt;

/// Which kind of destination a name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
	/// The domain of recipient addresses.
	Domain,
	/// A mail exchanger host that answered for a domain.
	Exchanger,
	/// A relay of a `[[transport]]` rule that refused `AUTH`.
	Relay,
}

impl Kind {
	/// `domain`, `exchanger` or `relay`.
	pub fn label(self) -> &'static str {
		match self {
			Kind::Domain => "domain",
			Kind::Exchanger => "exchanger",
			Kind::Relay => "relay",
		}
	}
}

/// A recipient domain, an exchanger host or a relay, normalised.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Destination {
	kind: Kind,
	name: String,
}

impl Destination {
	/// The destination of `kind` named `name`: IDNA to ASCII (when `name`
	/// is not a valid name, such as an address literal, it is kept as
	/// written), in lower case, without surrounding blanks or the trailing
	/// dot. The name of a relay is not a host name alone (see
	/// [`crate::config::Transport::hold_name`]): only its `host:port` is put
	/// in lower case, and what follows stays as written, as an account name
	/// is case sensitive.
	fn new(kind: Kind, name: &str) -> Self {
		let name = name.trim();
		let trimmed = name.trim_end_matches('.');
		let name = match kind {
			Kind::Relay => {
				let end = name.find(' ').unwrap_or(name.len());
				let (server, matched) = name.split_at(end);
				let server = match server.rsplit_once(':') {
					Some((host, port)) => format!("{}:{port}", host.trim_end_matches('.')),
					None => server.trim_end_matches('.').to_string(),
				};
				format!("{}{matched}", server.to_ascii_lowercase())
			}
			Kind::Domain | Kind::Exchanger => idna::domain_to_ascii(trimmed)
				.unwrap_or_else(|_| trimmed.to_string())
				.to_ascii_lowercase(),
		};
		Destination { kind, name }
	}

	/// The recipient domain `name`.
	pub fn domain(name: &str) -> Self {
		Self::new(Kind::Domain, name)
	}

	/// The exchanger host `host`.
	pub fn exchanger(host: &str) -> Self {
		Self::new(Kind::Exchanger, host)
	}

	/// The relay held under `name`.
	pub fn relay(name: &str) -> Self {
		Self::new(Kind::Relay, name)
	}

	/// The destination of a recipient address: its domain.
	pub fn of_recipient(address: &str) -> Self {
		Self::domain(
			address
				.rsplit_once('@')
				.map_or(address, |(_, domain)| domain),
		)
	}

	/// Which kind of destination it is.
	pub fn kind(&self) -> Kind {
		self.kind
	}

	/// The normalised name.
	pub fn as_str(&self) -> &str {
		&self.name
	}
}

impl fmt::Display for Destination {
	fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
		out.write_str(&self.name)
	}
}

#[cfg(test)]
mod tests;
