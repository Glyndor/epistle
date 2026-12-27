//! The `probe` subcommand: a quick, local healthcheck for the listeners
//! the running server has bound. TCP connects to published host addresses,
//! or local bind addresses inside the container, with a
//! short timeout, the greeting line read back and checked against
//! the protocol the listener advertises. Exit 1 if any listener failed.
//! Listeners whose host publication cannot be determined produce warnings.
//!
//! The probe runs as the user the listeners bound on in the container, and
//! as the service account when root runs it on a host; it does not
//! escalate privileges, ask for credentials, or send any mail. It
//! exists so the distroless container image (which only ships
//! `/usr/bin/epistle`, no shell, no curl) can answer the container
//! engine's healthcheck: the generated compose binds the
//! `["CMD", "/usr/bin/epistle", "probe", "--config", <path>]` form.
//!
//! Each probe speaks the wire the listener advertises: SMTP/IMAP/POP3
//! read the first line the server sends; HTTP listeners get a
//! `HEAD / HTTP/1.0` request and read the response status line;
//! `submissions` / `imaps` / `pop3s` open a TLS session first using
//! an unverified verifier so a self-signed certificate works without
//! provisioning trust anchors for the probe. The probe only has to
//! prove the server is up and answering its protocol.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls;

mod protocols;
mod verifier;
use super::term::table::Table;
use crate::config::{Config, Listener, ListenerKind};
use crate::tls::ensure_crypto_provider;
use protocols::*;
use verifier::*;

/// Per-listener timeout. Two seconds: long
/// enough to ride out a slow first byte from a freshly-started
/// listener, short enough that a stuck TLS handshake cannot wedge the
/// healthcheck past the engine's own probe interval.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum bytes the probe will buffer when reading a greeting or
/// response line. The server's first banner and the HTTP status line
/// fit in tens of bytes; a 4 KiB ceiling stops a misbehaving peer from
/// making the probe allocate forever.
const READ_CAP: usize = 4096;

/// What one probe saw. Used both for the human-readable output line
/// (`ok <kind> <addr>` / `fail <kind> <addr>: <reason>`) and as the
/// element shape for `--json`.
#[derive(Debug, Serialize)]
pub(super) struct ProbeLine {
	pub(super) kind: &'static str,
	pub(super) addr: String,
	pub(super) ok: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub(super) error: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub(super) warning: Option<String>,
	/// The listener is up but refused the probe because it is at its
	/// connection cap. Such a line is `ok`; the field is left out of the JSON
	/// when it is false.
	#[serde(skip_serializing_if = "is_false")]
	pub(super) at_limit: bool,
}

/// What the human-readable output says about a listener at its connection cap.
const AT_LIMIT: &str = "at its connection limit";

fn is_false(value: &bool) -> bool {
	!*value
}

/// Run the `probe` command. Loads the configuration file, dials each
/// configured listener at its published or local address, and reports.
/// Returns the exit code the dispatcher should propagate: SUCCESS
/// when no listener failed, FAILURE when at least one did. An unchecked
/// host publication produces a warning rather than a failure.
pub(super) fn run(config: &Config, json: bool, out: &mut impl std::io::Write) -> ExitCode {
	ensure_crypto_provider();
	let cert_path = pinned_cert_path(config);
	let results = match execute(config, cert_path.as_deref()) {
		Ok(results) => results,
		Err(error) => {
			super::style::error(format_args!("probe: {error}"));
			return ExitCode::FAILURE;
		}
	};
	render(&results, json, out);
	result_code(&results)
}

fn result_code(results: &[ProbeLine]) -> ExitCode {
	if results.iter().all(|line| line.ok || line.warning.is_some()) {
		ExitCode::SUCCESS
	} else {
		ExitCode::FAILURE
	}
}

/// The certificate file the probe pins: the one `serve` presents.
pub(super) fn pinned_cert_path(config: &Config) -> Option<PathBuf> {
	crate::tls::served_tls(config).map(|served| served.tls.cert_file)
}

/// Drive every listener probe from inside a one-thread runtime. The
/// runtime is required because the production call site (the CLI
/// subcommand) is synchronous; tests run the [`probe_all`] async
/// function directly on the `#[tokio::test]` runtime instead.
fn execute(config: &Config, tls_cert_path: Option<&Path>) -> std::io::Result<Vec<ProbeLine>> {
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.map_err(|error| std::io::Error::other(format!("build probe runtime: {error}")))?;
	runtime.block_on(published::probe(config, tls_cert_path, "podup"))
}

/// Probe every listener sequentially, returning one entry per listener
/// in input order. Sequential because there are typically only a
/// handful of listeners and the connections are short; spawning one
/// task per listener would not buy anything measurable here.
///
/// `tls_cert_path` is the path the operator has configured under
/// `[tls] cert_file`. The apply phase writes either
/// `<data_dir>/keys/cert.pem` for a static configuration or
/// `<data_dir>/acme/cert.pem` once ACME renewal takes over, so the
/// probe reads it straight from the parsed config and pins the
/// verifier against it. `None` is the no-TLS-configured case; TLS
/// listeners under that config still fail the probe, with a reason.
pub(super) async fn probe_all(
	listeners: &[Listener],
	tls_cert_path: Option<&Path>,
) -> std::io::Result<Vec<ProbeLine>> {
	let pinned = build_verifier(tls_cert_path);
	let mut out = Vec::with_capacity(listeners.len());
	for listener in listeners {
		let line = probe_one(listener, &pinned).await;
		out.push(line);
	}
	Ok(out)
}

async fn probe_one(
	listener: &Listener,
	pinned: &Option<Result<Arc<dyn ServerCertVerifier>, String>>,
) -> ProbeLine {
	let socket = listener.socket_addr();
	let mut addr = SocketAddr::new(loopback_for(listener.addr), socket.port());
	let kind = listener.kind.as_str();
	let result = match connect_listener_with(listener, tcp_connect).await {
		Ok((stream, answered)) => {
			addr = answered;
			probe_kind(listener, stream, pinned).await
		}
		Err(error) => Err(format!("connect: {error}")),
	};
	match result {
		Ok(greeting) => ProbeLine {
			kind,
			addr: addr.to_string(),
			ok: true,
			error: None,
			warning: None,
			at_limit: greeting == Greeting::AtLimit,
		},
		Err(reason) => ProbeLine {
			kind,
			addr: addr.to_string(),
			ok: false,
			error: Some(reason),
			warning: None,
			at_limit: false,
		},
	}
}

/// Replace an unspecified bind address (`0.0.0.0` or `::`) with the
/// matching loopback: `127.0.0.1` for an IPv4 listener, `::1` for an
/// IPv6 listener. Anything else passes through unchanged so an
/// operator who bound the listener to a specific address (e.g.
/// `127.0.0.5`) is probed on that exact address.
fn loopback_for(addr: IpAddr) -> IpAddr {
	match addr {
		IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
		IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
		other => other,
	}
}

async fn connect_listener_with<S, F, Fut>(
	listener: &Listener,
	mut connect: F,
) -> std::io::Result<(S, SocketAddr)>
where
	F: FnMut(SocketAddr) -> Fut,
	Fut: std::future::Future<Output = std::io::Result<S>>,
{
	let addr = SocketAddr::new(loopback_for(listener.addr), listener.socket_addr().port());
	match connect(addr).await {
		Ok(stream) => Ok((stream, addr)),
		Err(error)
			if listener.addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
				&& matches!(
					error.kind(),
					std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
				) =>
		{
			// Container port publishing may expose only IPv4 on the host.
			let ipv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
			connect(ipv4).await.map(|stream| (stream, ipv4))
		}
		Err(error) => Err(error),
	}
}

async fn probe_kind(
	listener: &Listener,
	stream: TcpStream,
	pinned: &Option<Result<Arc<dyn ServerCertVerifier>, String>>,
) -> Result<Greeting, String> {
	match listener.kind {
		ListenerKind::Smtp => probe_smtp(stream).await,
		ListenerKind::Submission => probe_smtp(stream).await,
		ListenerKind::Submissions => probe_submissions(stream, pinned).await,
		ListenerKind::Imap => probe_imap(stream).await,
		ListenerKind::Imaps => probe_imaps(stream, pinned).await,
		ListenerKind::Pop3s => probe_pop3s(stream, pinned).await,
		ListenerKind::Autoconfigs => probe_https(stream, pinned).await.map(|()| Greeting::Ready),
		ListenerKind::ManageSieve => probe_sieve(stream).await,
		ListenerKind::Api
		| ListenerKind::Jmap
		| ListenerKind::Scim
		| ListenerKind::Oauth
		| ListenerKind::WebDav
		| ListenerKind::Acme
		| ListenerKind::Autoconfig
		| ListenerKind::Metrics => probe_http(stream).await.map(|()| Greeting::Ready),
	}
}
async fn tcp_connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
	match timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
		Ok(Ok(stream)) => Ok(stream),
		Ok(Err(error)) => Err(error),
		Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
	}
}

/// Open a TLS session on top of an already-connected `stream`. The
/// caller supplies the verifier; the probe-side wrapper
/// ([`PinnedCertVerifier`]) pins the presented certificate to the
/// operator's `[tls] cert_file` so a renewed-but-not-reloaded listener
/// shows up as a fail line, not a silent pass.
async fn tls_handshake(
	stream: TcpStream,
	verifier: Arc<dyn ServerCertVerifier>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
	// rustls's client config builder state machine: `WantsVerifier` is
	// what `ClientConfig::builder()` returns. A custom verifier sits
	// behind `.dangerous()`, and the result is `WantsClientCert`,
	// which closes with `.with_no_client_auth()`. The builder used to
	// require version selection between the verifier step and the
	// client-auth step; that path is now satisfied upstream of this
	// function (`.builder()` ships with `DEFAULT_VERSIONS`).
	let config = ClientConfig::builder()
		.dangerous()
		.with_custom_certificate_verifier(verifier)
		.with_no_client_auth();
	let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
	let server_name =
		ServerName::try_from("localhost").map_err(|error| format!("server name: {error}"))?;
	match timeout(PROBE_TIMEOUT, connector.connect(server_name, stream)).await {
		Ok(Ok(tls)) => Ok(tls),
		Ok(Err(error)) => Err(format!("tls handshake: {error}")),
		Err(_) => Err("tls handshake: timeout".to_string()),
	}
}
/// Read one line (up to CRLF) from `reader`, bounded by
/// `READ_CAP`. The timeout applies to the whole read, not per byte,
/// so a server that answers an HTTP body but no status line still
/// surfaces as an error.
async fn read_line<R>(reader: &mut R) -> Result<String, String>
where
	R: AsyncReadExt + Unpin,
{
	let mut buf = Vec::with_capacity(128);
	let read = timeout(PROBE_TIMEOUT, async {
		let mut byte = [0u8; 1];
		loop {
			let got = reader
				.read(&mut byte)
				.await
				.map_err(|error| format!("read: {error}"))?;
			if got == 0 {
				return Err("read: peer closed before line".to_string());
			}
			if byte[0] == b'\n' {
				return Ok(());
			}
			if buf.len() >= READ_CAP {
				return Err(format!("read: line longer than {} bytes", READ_CAP));
			}
			buf.push(byte[0]);
		}
	})
	.await;
	match read {
		Ok(Ok(())) => {
			if buf.last() == Some(&b'\r') {
				buf.pop();
			}
			Ok(String::from_utf8(buf).map_err(|_| "read: response is not UTF-8".to_string())?)
		}
		Ok(Err(error)) => Err(error),
		Err(_) => Err("read: timeout".to_string()),
	}
}

/// Print the probe results to `out`: JSON, an aligned table on a terminal,
/// or the plain `ok <kind> <addr>` lines scripts read.
pub(super) fn render(lines: &[ProbeLine], json: bool, out: &mut impl std::io::Write) {
	if json {
		match serde_json::to_string_pretty(lines) {
			Ok(bytes) => {
				let _ = writeln!(out, "{bytes}");
			}
			Err(error) => {
				super::style::error(format_args!("probe: encode result: {error}"));
			}
		}
		return;
	}
	if let Some(decor) = super::term::stdout(json) {
		let mut table = Table::new(&["STATE", "SERVICE", "ADDRESS", "DETAIL"]).state_col(0);
		for line in lines {
			let state = if line.warning.is_some() {
				"warn"
			} else if line.ok {
				"ok"
			} else {
				"fail"
			};
			let detail = line
				.warning
				.as_ref()
				.or(line.error.as_ref())
				.cloned()
				.or_else(|| line.at_limit.then(|| AT_LIMIT.to_string()))
				.unwrap_or_default();
			table.push(vec![
				state.into(),
				line.kind.into(),
				line.addr.clone(),
				detail,
			]);
		}
		let _ = table.write(decor, out);
		return;
	}
	for line in lines {
		let _ = match (&line.warning, &line.error) {
			(Some(reason), _) => writeln!(out, "warn {} {}: {reason}", line.kind, line.addr),
			(None, None) if line.at_limit => {
				writeln!(out, "ok {} {}: {AT_LIMIT}", line.kind, line.addr)
			}
			(None, None) => writeln!(out, "ok {} {}", line.kind, line.addr),
			(None, Some(reason)) => writeln!(out, "fail {} {}: {reason}", line.kind, line.addr),
		};
	}
}

#[cfg(test)]
mod tests;

pub(super) mod published;
