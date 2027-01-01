//! Read-only reachability probe for a configured smarthost.
//!
//! Walks the same handshake `deliver` performs before it starts a mail
//! transaction (greeting, EHLO, STARTTLS or implicit TLS, AUTH) and stops
//! with QUIT, so no envelope or message is ever sent. The error is for the
//! terminal of who asked: it is not stored.

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conn, DeliveryError, tls_connect};
use crate::queue::timeouts::Phase;

/// Handshake `stream` as a relay client and report each completed step in
/// `steps`. STARTTLS, when requested, is authenticated against the web PKI the
/// way relay delivery does it. AUTH is only attempted over TLS.
pub async fn probe<S>(
	stream: S,
	server_name: &str,
	ehlo_hostname: &str,
	starttls: bool,
	auth: Option<(&str, &str)>,
	steps: &mut Vec<&'static str>,
) -> Result<(), DeliveryError>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	probe_with(
		stream,
		server_name,
		ehlo_hostname,
		starttls,
		auth,
		true,
		steps,
	)
	.await
}

/// [`probe`] for a smarthost that speaks TLS from the first byte: the
/// handshake comes first, authenticated against the web PKI as relay delivery
/// does it, and the greeting is read inside it.
pub async fn probe_implicit<S>(
	stream: S,
	server_name: &str,
	ehlo_hostname: &str,
	auth: Option<(&str, &str)>,
	steps: &mut Vec<&'static str>,
) -> Result<(), DeliveryError>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	steps.push("connect");
	let (tls, _chain) = tls_connect(Box::new(stream), server_name, true)
		.await
		.map_err(|(error, _)| error)?;
	steps.push("TLS");
	let mut conn = Conn::new(Box::new(tls));
	conn.expect(220, Phase::Greeting).await?;
	conn.command(&format!("EHLO {ehlo_hostname}"), 250, Phase::Command)
		.await?;
	steps.push("EHLO");
	finish(conn, true, auth, steps).await
}

async fn probe_with<S>(
	stream: S,
	server_name: &str,
	ehlo_hostname: &str,
	starttls: bool,
	auth: Option<(&str, &str)>,
	authenticate_pkix: bool,
	steps: &mut Vec<&'static str>,
) -> Result<(), DeliveryError>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let mut conn = Conn::new(Box::new(stream));
	conn.expect(220, Phase::Greeting).await?;
	steps.push("connect");
	conn.command(&format!("EHLO {ehlo_hostname}"), 250, Phase::Command)
		.await?;
	steps.push("EHLO");
	if starttls {
		if !conn.offers_keyword("STARTTLS") {
			return Err(DeliveryError::Permanent(
				"smarthost does not offer STARTTLS".into(),
			));
		}
		conn.command("STARTTLS", 220, Phase::Command).await?;
		let (tls, _chain) = tls_connect(conn.into_inner(), server_name, authenticate_pkix)
			.await
			.map_err(|(error, _)| error)?;
		conn = Conn::new(Box::new(tls));
		conn.command(&format!("EHLO {ehlo_hostname}"), 250, Phase::Command)
			.await?;
		steps.push("STARTTLS");
	}
	finish(conn, starttls, auth, steps).await
}

/// AUTH, when the rule has credentials and the session is encrypted, then
/// QUIT.
async fn finish(
	mut conn: Conn,
	encrypted: bool,
	auth: Option<(&str, &str)>,
	steps: &mut Vec<&'static str>,
) -> Result<(), DeliveryError> {
	if let Some((username, password)) = auth {
		if !encrypted {
			return Err(DeliveryError::Permanent(
				"relay AUTH requires STARTTLS".into(),
			));
		}
		let token = super::step::plain_token(username, password);
		match super::step::send_auth(&mut conn, &token).await? {
			(235, _) => {}
			(code, raw) => {
				return Err(redact::refusal(code, &raw, &token, username, password));
			}
		}
		steps.push("AUTH");
	}
	// The server may drop the connection right after QUIT; the probe already
	// has everything it needs.
	let _ = conn.command("QUIT", 221, Phase::Quit).await;
	steps.push("QUIT");
	Ok(())
}

mod redact;

#[cfg(test)]
mod tests;
