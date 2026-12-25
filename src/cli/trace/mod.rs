//! Tracing subscriber setup: an env-filtered fmt layer.

use crate::config::{Config, Otel};

mod filter;

/// A type-erased tracing layer attached at the registry root.
type BoxedLayer = Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync>;

/// What `serve` says when the configuration still has an `[otel]` section.
const OTEL_IGNORED: &str = "the [otel] section is ignored: this version does not export traces";

/// Install the global tracing subscriber: an env-filtered fmt layer. A
/// configuration that still has `[otel]` loads, and a warning says the section
/// does nothing.
pub(super) fn init_tracing(config: &Config) {
	use tracing_subscriber::Layer as _;
	use tracing_subscriber::layer::SubscriberExt;
	use tracing_subscriber::util::SubscriberInitExt;

	let filter = filter::log_filter(std::env::var("RUST_LOG").ok().as_deref());
	let layers: Vec<BoxedLayer> = vec![match config.log_format {
		crate::config::LogFormat::Json => tracing_subscriber::fmt::layer()
			.json()
			.with_writer(std::io::stderr)
			.boxed(),
		crate::config::LogFormat::Text => tracing_subscriber::fmt::layer()
			.with_writer(std::io::stderr)
			.boxed(),
	}];

	// Layers attach at `Registry`; the env filter then applies to all of them.
	// `try_init`: the process runs this once, but the test binary installs a
	// global subscriber of its own first, and `init` would panic on it.
	let _ = tracing_subscriber::registry()
		.with(layers)
		.with(filter)
		.try_init();

	if let Some(notice) = otel_notice(config.otel.as_ref()) {
		super::style::warn(notice);
	}
}

/// The warning for a configured `[otel]`, or nothing when the section is
/// absent.
fn otel_notice(otel: Option<&Otel>) -> Option<&'static str> {
	otel.map(|_| OTEL_IGNORED)
}

#[cfg(test)]
pub(crate) mod capture;

#[cfg(test)]
mod tests;
