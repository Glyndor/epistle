//! The `[otel]` section, kept so a configuration that has it still loads.

use serde::Deserialize;

/// The former OTLP trace export. epistle no longer exports traces: the section
/// is still read, so a configuration that has it keeps loading, and `serve`
/// warns that it is ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otel {
	/// Formerly the OTLP/HTTP endpoint of the collector. Still required when the section is present.
	pub endpoint: String,
	/// Formerly the `service.name` resource attribute.
	#[serde(default = "default_service_name")]
	pub service_name: String,
}

/// Default of `service_name`.
fn default_service_name() -> String {
	"epistle".to_string()
}

#[cfg(test)]
mod tests;
