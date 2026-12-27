//! Where `[antispam_llm] endpoint` may be reached.
//!
//! The API key and the text of the message go to the endpoint, so a plain
//! `http` endpoint is used only where the traffic cannot be read by someone
//! else: a loopback address, or a private one the operator allowed. The
//! address a name resolves to is checked again when the connection is made.

use std::net::{IpAddr, Ipv4Addr};

use super::Llm;
use crate::config::embedded_ipv4;

/// Whether the content of a message may go unencrypted to `ip`: only to a
/// network of the operator, which is loopback, the RFC 1918 private ranges,
/// the shared range `100.64/10` (overlay networks) and the IPv6 unique-local
/// range `fc00::/7`. An IPv6 address that carries an IPv4 address is judged by
/// that address. Everything else is refused, so link-local is never accepted:
/// cloud machines serve their credentials at `169.254.169.254` and `fe80::/10`.
pub(crate) fn is_operator_network(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(ip) => is_operator_v4(ip),
		IpAddr::V6(ip) => {
			if ip.is_loopback() {
				return true;
			}
			match embedded_ipv4(ip) {
				Some(carried) => is_operator_v4(carried),
				None => ip.is_unique_local(),
			}
		}
	}
}

fn is_operator_v4(ip: Ipv4Addr) -> bool {
	let [a, b, _, _] = ip.octets();
	let shared = a == 100 && (64..=127).contains(&b);
	ip.is_loopback() || ip.is_private() || shared
}

/// How the endpoint may be reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointClass {
	/// `https`: the key and the text travel under TLS, to any address.
	Tls,
	/// `http` to loopback, a literal or `localhost`: it never leaves the host.
	Loopback,
	/// `http` to an address of the operator's network, or to a name, with
	/// `allow_private_endpoint`. Each address a name resolves to is checked
	/// again at connect time.
	Plain,
	/// `http` to a public address, or to any address without the option. The
	/// key and the text would travel in clear, so they are not sent.
	PlainRefused,
}

impl EndpointClass {
	/// Whether a request may be made to the endpoint at all.
	pub fn may_send(self) -> bool {
		!matches!(self, Self::PlainRefused)
	}

	/// Whether the connection is plain `http`, so the address it reaches is
	/// checked before the key is sent.
	pub fn is_plain(self) -> bool {
		matches!(self, Self::Loopback | Self::Plain)
	}
}

/// Classify `endpoint`. An endpoint that is not an `https` or `http` URL with
/// a host is an error, which names the reason.
pub fn classify_endpoint(endpoint: &str, allow_private: bool) -> Result<EndpointClass, String> {
	let url = url::Url::parse(endpoint).map_err(|_| "is not a URL".to_string())?;
	let host = url.host().ok_or_else(|| "has no host".to_string())?;
	let loopback = match host {
		url::Host::Ipv4(ip) => ip.is_loopback(),
		// `::ffff:127.0.0.1` is the IPv4 loopback address written as IPv6.
		url::Host::Ipv6(ip) => IpAddr::V6(ip).to_canonical().is_loopback(),
		url::Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
	};
	match url.scheme() {
		"https" => Ok(EndpointClass::Tls),
		"http" if loopback => Ok(EndpointClass::Loopback),
		"http" => {
			// A name may resolve to an operator address, so it is allowed here and
			// judged when it is resolved; a literal is judged now.
			let may_be_operator = match host {
				url::Host::Ipv4(ip) => is_operator_network(IpAddr::V4(ip)),
				url::Host::Ipv6(ip) => is_operator_network(IpAddr::V6(ip)),
				url::Host::Domain(_) => true,
			};
			Ok(if allow_private && may_be_operator {
				EndpointClass::Plain
			} else {
				EndpointClass::PlainRefused
			})
		}
		other => Err(format!(
			"uses the scheme {other}, which is not https or http"
		)),
	}
}

impl Llm {
	/// What the operator is told about the endpoint, when it is plain `http`
	/// that is not sent to. The notice names the setting and the host, never
	/// the key.
	pub fn endpoint_notice(&self) -> Option<String> {
		let class = classify_endpoint(&self.endpoint, self.allow_private_endpoint).ok()?;
		if class != EndpointClass::PlainRefused {
			return None;
		}
		let host = url::Url::parse(&self.endpoint)
			.ok()?
			.host_str()?
			.to_string();
		Some(format!(
			"[antispam_llm] endpoint {host} is plain http to an address that is not loopback: \
			 the API key and the message text are not sent to it, and the classifier answers \
			 as when the provider does not respond. Use https, or for an address of the \
			 operator's own network set \
			 allow_private_endpoint = true. A future minor version refuses to load this setting."
		))
	}
}
