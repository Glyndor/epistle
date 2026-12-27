//! The WebDAV listener. The `[api] trusted_proxies` list is shared
//! with the API listener so a request that reached the server through a
//! trusted reverse proxy is logged under the real client address, not the
//! proxy's own socket peer. `[api] trusted_proxies = []` (no `[api]`
//! section) trusts no proxy.

use crate::config::Config;
use crate::directory_store::DirectoryHandle;
use crate::net::http_serve::Limits;

/// The future that serves the WebDAV listener.
///
/// It is returned, not spawned: `serve` starts it once the privileges are
/// dropped.
pub(super) fn future(
	listener: tokio::net::TcpListener,
	config: &Config,
	directory: DirectoryHandle,
	http_limits: Limits,
) -> super::tasks::ListenerTask {
	let trusted_proxies = config
		.api
		.as_ref()
		.map_or(Vec::new(), |a| a.trusted_proxies.clone());
	// Same default and same measure as IMAP QUOTA and SMTP delivery. The
	// configuration already loaded once at start-up, so a failure here means
	// the key went away since: the listener then fails closed.
	let crypto = match crate::storage::MessageCrypto::from_full_config(config) {
		Ok(crypto) => crypto,
		Err(error) => return Box::pin(async move { Err(std::io::Error::other(error)) }),
	};
	let quota_default = config
		.quota_bytes
		.unwrap_or(crate::imap::session::DEFAULT_QUOTA_BYTES);
	let state = crate::webdav::WebDavState {
		directory,
		data_dir: config.data_dir.clone(),
		trusted_proxies,
		quota_default: 0,
		crypto: crate::storage::MessageCrypto::disabled(),
	}
	.with_quota(quota_default, crypto);
	let router = crate::webdav::router_for(state);
	let data_dir = config.data_dir.clone();
	let task = super::tasks::serve_http(listener, router, http_limits);
	// The leftovers of an interrupted write are removed beside the listener,
	// which answers from its first moment. The walk runs on a thread of its
	// own, and its handle is dropped, so the stop of the listener does not wait
	// for it. A staging file younger than the staging TTL is kept, so a write
	// in progress is not touched.
	Box::pin(async move {
		drop(spawn_staging_sweep(data_dir));
		task.await
	})
}

/// The walk of the staging files, on a thread of its own. The runtime waits
/// for its blocking pool when it stops, so a walk over every account must not
/// run there: the stop of the listener would wait for it.
pub(super) fn spawn_staging_sweep(data_dir: std::path::PathBuf) -> std::thread::JoinHandle<()> {
	std::thread::spawn(move || crate::webdav::handler::sweep_staging(&data_dir))
}
