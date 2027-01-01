//! What the start of `serve` leaves in the data directory.

mod folder_lease;
mod leftovers;
mod lost_registry;
mod stale_link;

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

/// Wait until the listener on `port` answers. A connection is accepted by the
/// kernel as soon as the socket is bound, and waits there until `server`
/// serves, so only a byte read back says that it does.
pub(super) async fn answered(port: u16, server: &mut JoinHandle<std::io::Result<()>>) {
	let ask = async {
		loop {
			if server.is_finished() {
				panic!("the server stopped: {:?}", (&mut *server).await);
			}
			if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
				let request =
					b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
				let mut byte = [0u8; 1];
				if stream.write_all(request).await.is_ok()
					&& matches!(stream.read(&mut byte).await, Ok(1))
				{
					return;
				}
			}
			tokio::time::sleep(Duration::from_millis(40)).await;
		}
	};
	tokio::time::timeout(Duration::from_secs(60), ask)
		.await
		.expect("the server never answered");
	assert!(!server.is_finished(), "the server stopped");
}
