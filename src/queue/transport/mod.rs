//! Runtime side of outbound transports: opening a connection to a smarthost,
//! optionally through a SOCKS5 proxy. Route selection lives in
//! [`crate::config::transport`]; this module only does the connecting.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::client::DeliveryError;
use super::local_failure::LocalFailure;
use super::resolver::{BoxedStream, arrange, connect_any};
use super::timeouts::{Phase, within};
use crate::config::AddressFamily;

/// Connect to a smarthost `host:port`, directly or via a SOCKS5 proxy
/// (`proxy_host:proxy_port`), over the families `family` allows; through a
/// proxy the address of the smarthost is the proxy's to choose. Connection
/// failures are transient (retry later).
pub async fn relay_connect(
	host: &str,
	port: u16,
	socks_proxy: Option<&str>,
	family: AddressFamily,
) -> Result<BoxedStream, DeliveryError> {
	let stream = match socks_proxy {
		Some(proxy) => socks5_connect(proxy, host, port).await?,
		None => within(Phase::Connect, direct_connect(host, port, family)).await?,
	};
	Ok(Box::new(stream))
}

/// Connect to `host:port` without a proxy.
async fn direct_connect(
	host: &str,
	port: u16,
	family: AddressFamily,
) -> Result<TcpStream, DeliveryError> {
	let addresses = tokio::net::lookup_host((host, port))
		.await
		.map_err(|error| transient(format!("relay connect: {error}")))?
		.collect();
	connect_relay(host, family, addresses, TcpStream::connect).await
}

/// Open a connection to one of the `addresses` of the relay `host`, chosen
/// and bounded as those of an exchanger are.
async fn connect_relay<S, F, Fut>(
	host: &str,
	family: AddressFamily,
	addresses: Vec<SocketAddr>,
	open: F,
) -> Result<S, DeliveryError>
where
	F: FnMut(SocketAddr) -> Fut,
	Fut: Future<Output = std::io::Result<S>>,
{
	// The only refusal of `arrange` is that no address is of an allowed family.
	let addresses = arrange(family, addresses)
		.map_err(|error| LocalFailure::FamilyExcluded.transient(host, &error.to_string()))?;
	connect_any(&addresses, open)
		.await
		.map_err(|error| transient(format!("relay connect: {error}")))
}

/// Open a TCP connection to `target_host:target_port` through a SOCKS5 proxy
/// (RFC 1928, no-authentication method). The proxy resolves the target name.
/// Reaching the proxy and the proxy reaching the target each get
/// [`Phase::Connect`].
async fn socks5_connect(
	proxy: &str,
	target_host: &str,
	target_port: u16,
) -> Result<TcpStream, DeliveryError> {
	if target_host.len() > 255 {
		return Err(DeliveryError::Permanent(
			"socks: target host too long".into(),
		));
	}
	let mut stream = within(Phase::Connect, async {
		TcpStream::connect(proxy)
			.await
			.map_err(|error| transient(format!("socks connect: {error}")))
	})
	.await?;
	socks5_negotiate(&mut stream, target_host, target_port).await?;
	Ok(stream)
}

/// [`socks5_handshake`], bounded by [`Phase::Connect`]: the proxy has that
/// long to reach the target and say so.
async fn socks5_negotiate<S>(
	stream: &mut S,
	target_host: &str,
	target_port: u16,
) -> Result<(), DeliveryError>
where
	S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	within(
		Phase::Connect,
		socks5_handshake(stream, target_host, target_port),
	)
	.await
}

/// The SOCKS5 greeting and CONNECT request over an open proxy connection,
/// leaving `stream` positioned at the tunnelled payload.
async fn socks5_handshake<S>(
	stream: &mut S,
	target_host: &str,
	target_port: u16,
) -> Result<(), DeliveryError>
where
	S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	let host = target_host.as_bytes();

	// Greeting: version 5, one method, "no authentication required" (0x00).
	stream
		.write_all(&[0x05, 0x01, 0x00])
		.await
		.map_err(|error| transient(format!("socks greet: {error}")))?;
	let mut method = [0u8; 2];
	stream
		.read_exact(&mut method)
		.await
		.map_err(|error| transient(format!("socks method: {error}")))?;
	if method != [0x05, 0x00] {
		return Err(DeliveryError::Permanent(
			"socks: proxy rejected no-auth method".into(),
		));
	}

	// CONNECT request, address type 3 (domain name); the proxy resolves it.
	let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
	request.extend_from_slice(host);
	request.extend_from_slice(&target_port.to_be_bytes());
	stream
		.write_all(&request)
		.await
		.map_err(|error| transient(format!("socks request: {error}")))?;

	// Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT. REP 0 == success.
	let mut head = [0u8; 4];
	stream
		.read_exact(&mut head)
		.await
		.map_err(|error| transient(format!("socks reply: {error}")))?;
	if head[0] != 0x05 {
		return Err(DeliveryError::Permanent("socks: bad reply version".into()));
	}
	if head[1] != 0x00 {
		return Err(DeliveryError::Transient(format!(
			"socks: connect failed (code {})",
			head[1]
		)));
	}
	// Drain the bound address so the stream is positioned at the payload.
	let addr_len = match head[3] {
		0x01 => 4,  // IPv4
		0x04 => 16, // IPv6
		0x03 => {
			let mut len = [0u8; 1];
			stream
				.read_exact(&mut len)
				.await
				.map_err(|error| transient(format!("socks bind len: {error}")))?;
			len[0] as usize
		}
		_ => {
			return Err(DeliveryError::Permanent(
				"socks: bad bound address type".into(),
			));
		}
	};
	let mut rest = vec![0u8; addr_len + 2]; // address + 2-byte port
	stream
		.read_exact(&mut rest)
		.await
		.map_err(|error| transient(format!("socks bind addr: {error}")))?;
	Ok(())
}

fn transient(reason: String) -> DeliveryError {
	DeliveryError::Transient(reason)
}

#[cfg(test)]
mod tests;
