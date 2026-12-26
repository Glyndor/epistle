//! What a client that does not take its answer can hold on a plain-HTTP
//! listener. A write that waits the stall window without progress is cut;
//! once an answer has sent its first mebibyte, the client has to keep up
//! with the minimum rate, and each answer of a keep-alive connection starts
//! its own count. A client that reads in good time keeps its answer. Time is
//! paused, so nothing waits.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use super::*;
use crate::net::accept::Accept;

/// An answer many times the size of the duplex buffer the client reads from.
const BIG: usize = 4 * 1024 * 1024;

/// Longer than the stall window and the rate window together, far shorter
/// than forever.
const PATIENCE: Duration = Duration::from_secs(300);

/// A connection whose end the test can see.
struct Watched {
	inner: DuplexStream,
	dropped: Arc<AtomicBool>,
}

impl Drop for Watched {
	fn drop(&mut self) {
		self.dropped.store(true, Ordering::SeqCst);
	}
}

impl AsyncRead for Watched {
	fn poll_read(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut ReadBuf<'_>,
	) -> Poll<io::Result<()>> {
		Pin::new(&mut self.inner).poll_read(cx, buf)
	}
}

impl AsyncWrite for Watched {
	fn poll_write(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &[u8],
	) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.inner).poll_write(cx, buf)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.inner).poll_flush(cx)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.inner).poll_shutdown(cx)
	}
}

/// Hands out one connection, then waits forever.
struct OneConnection(Mutex<Option<Watched>>);

impl Accept for OneConnection {
	type Stream = Watched;

	fn accept(&self) -> impl Future<Output = io::Result<(Watched, SocketAddr)>> + Send {
		let next = self.0.lock().expect("connection").take();
		async move {
			match next {
				Some(stream) => Ok((stream, "192.0.2.1:4000".parse().expect("addr"))),
				None => std::future::pending().await,
			}
		}
	}
}

/// Serves `GET /` with answers of `size` octets over a duplex stream. The
/// client end is returned with a flag that is set when the server ends the
/// connection.
async fn listen(size: usize) -> (DuplexStream, Arc<AtomicBool>) {
	let router = Router::new().route(
		"/",
		axum::routing::get(move || async move { vec![7u8; size] }),
	);
	let (client, server) = tokio::io::duplex(64 * 1024);
	let dropped = Arc::new(AtomicBool::new(false));
	let listener = OneConnection(Mutex::new(Some(Watched {
		inner: server,
		dropped: dropped.clone(),
	})));
	tokio::spawn(serve_on_with(listener, router, Limits::default()));
	(client, dropped)
}

/// Serves one `GET` of an answer of `size` octets over a duplex stream. The
/// client end is returned with a flag that is set when the server ends the
/// connection.
async fn serving(size: usize) -> (DuplexStream, Arc<AtomicBool>) {
	let (mut client, dropped) = listen(size).await;
	client
		.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		.await
		.expect("request");
	(client, dropped)
}

/// Takes one answer of a keep-alive connection, reading `chunk` octets every
/// `every`, and returns its body length, or the octets that arrived before
/// the server closed the connection.
async fn take_answer_at(client: &mut DuplexStream, chunk: usize, every: Duration) -> usize {
	let mut head = Vec::new();
	while !head.ends_with(b"\r\n\r\n") {
		let mut octet = [0u8; 1];
		if client.read(&mut octet).await.expect("head octet") == 0 {
			return 0;
		}
		head.push(octet[0]);
	}
	let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
	let length: usize = head
		.lines()
		.find_map(|line| line.strip_prefix("content-length:"))
		.expect("a content-length")
		.trim()
		.parse()
		.expect("a length");
	let mut received = 0;
	let mut buf = vec![0u8; chunk];
	while received < length {
		tokio::time::sleep(every).await;
		let want = (length - received).min(chunk);
		let n = client.read(&mut buf[..want]).await.expect("body");
		if n == 0 {
			break;
		}
		received += n;
	}
	received
}

#[tokio::test(start_paused = true)]
async fn each_answer_of_a_keep_alive_connection_gets_its_own_first_mebibyte() {
	// Two answers under the first mebibyte each, over one connection, read at
	// 64 KiB every 25 seconds, below the minimum rate. Each window that a
	// write waits in holds 128 KiB, under the 300 KiB the rate asks for. The
	// second answer is not held to the rate for the octets of the first.
	const ANSWER: usize = 600 * 1024;
	let (mut client, _dropped) = listen(ANSWER).await;
	for answer in 1..=2 {
		client
			.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			.await
			.expect("request");
		let received = take_answer_at(&mut client, 64 * 1024, Duration::from_secs(25)).await;
		assert_eq!(
			received, ANSWER,
			"answer {answer} of a keep-alive connection was cut at {received} octets"
		);
	}
}

#[tokio::test(start_paused = true)]
async fn an_answer_the_client_never_reads_is_cut_off() {
	let (_client, dropped) = serving(BIG).await;
	tokio::time::sleep(PATIENCE).await;
	assert!(
		dropped.load(Ordering::SeqCst),
		"a client that stopped reading kept its connection"
	);
}

#[tokio::test(start_paused = true)]
async fn a_client_below_the_minimum_rate_past_the_first_mebibyte_is_cut_off() {
	let (mut client, dropped) = serving(BIG).await;
	// A fast start takes the answer past the first mebibyte.
	let mut fast = vec![0u8; 1536 * 1024];
	client.read_exact(&mut fast).await.expect("fast start");
	// Then one byte every 25 seconds: each wait stays under the stall window,
	// so only the rate can end the connection.
	for _ in 0..20 {
		tokio::time::sleep(Duration::from_secs(25)).await;
		let mut one = [0u8; 1];
		client.read_exact(&mut one).await.expect("one byte");
		if dropped.load(Ordering::SeqCst) {
			return;
		}
	}
	panic!("a client that takes a byte in 25 seconds kept its connection past the rate window");
}

#[tokio::test(start_paused = true)]
async fn a_client_above_the_minimum_rate_gets_the_whole_answer() {
	let (mut client, _dropped) = serving(BIG).await;
	let mut received = 0usize;
	let mut chunk = vec![0u8; 64 * 1024];
	loop {
		// 64 KiB a second is far above the minimum rate.
		tokio::time::sleep(Duration::from_secs(1)).await;
		let n = client.read(&mut chunk).await.expect("read");
		if n == 0 {
			break;
		}
		received += n;
	}
	assert!(
		received >= BIG,
		"a client at 64 KiB a second got {received} octets of {BIG}"
	);
}

#[tokio::test(start_paused = true)]
async fn a_slow_client_below_the_first_mebibyte_keeps_its_answer() {
	const SMALL: usize = 128 * 1024;
	let (mut client, _dropped) = serving(SMALL).await;
	let mut received = 0usize;
	let mut chunk = vec![0u8; 4 * 1024];
	loop {
		// Every wait stays under the stall window.
		tokio::time::sleep(Duration::from_secs(25)).await;
		let n = client.read(&mut chunk).await.expect("read");
		if n == 0 {
			break;
		}
		received += n;
	}
	assert!(
		received >= SMALL,
		"a slow client got {received} octets of {SMALL}"
	);
}
