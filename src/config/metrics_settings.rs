//! The `[metrics]` section: what `/metrics` says beyond the server's own
//! counters.

use serde::Deserialize;

/// What the server's metrics carry.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSettings {
	/// Whether the accepted, relayed, deferred and bounced counters carry the
	/// hosted domain as a `domain` label. Off by default: who reads the
	/// metrics then learns the hosted domains.
	#[serde(default)]
	pub domain_labels: bool,
}
