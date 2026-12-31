//! The files under `examples/monitoring/` and the list of metrics in the
//! documentation name what is exported, and nothing else.

use std::collections::BTreeSet;

use super::*;

const ALERTS: &str = include_str!("../../../examples/monitoring/alerts.yml");
const DASHBOARD: &str = include_str!("../../../examples/monitoring/grafana-dashboard.json");
const CONFIGURATION: &str = include_str!("../../../docs/configuration.md");

/// The name of every family, with a host attached so that its series exist.
async fn exported() -> BTreeSet<String> {
	let dir = tempfile::tempdir().expect("tempdir");
	let spool = crate::storage::FsSpool::open(dir.path()).expect("spool");
	let metrics = Metrics::new();
	let host = Host::new(spool, dir.path().to_path_buf(), || {
		vec![("mail.example.org".to_string(), 1)]
	});
	metrics.attach_host(host.with_bounds(std::time::Duration::from_secs(30), 100));
	metrics
		.host
		.get()
		.expect("host")
		.refresh(std::time::Instant::now())
		.await;
	metrics
		.render()
		.lines()
		.filter_map(|line| line.strip_prefix("# TYPE "))
		.filter_map(|rest| rest.split(' ').next())
		.map(str::to_string)
		.collect()
}

/// The `mail_` names a text mentions, a histogram's series as its family.
fn mentioned(text: &str) -> BTreeSet<String> {
	text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
		.filter(|word| word.starts_with("mail_"))
		.map(|word| {
			["_bucket", "_sum", "_count"]
				.iter()
				.find_map(|suffix| word.strip_suffix(suffix))
				.unwrap_or(word)
				.to_string()
		})
		.collect()
}

#[tokio::test]
async fn the_alert_rules_and_the_dashboard_use_exported_names() {
	let exported = exported().await;
	let dashboard: serde_json::Value = serde_json::from_str(DASHBOARD).expect("dashboard JSON");
	assert!(
		dashboard["panels"]
			.as_array()
			.is_some_and(|p| !p.is_empty())
	);
	for (file, text) in [("alerts", ALERTS), ("dashboard", DASHBOARD)] {
		let names = mentioned(text);
		assert!(!names.is_empty(), "{file}");
		// The filesystem series exist on Unix only.
		for name in names
			.iter()
			.filter(|name| cfg!(unix) || !name.starts_with("mail_disk_"))
		{
			assert!(exported.contains(name), "{file}: {name}");
		}
	}
	for alert in [
		"EpistleQueueOld",
		"EpistleQueueGrowing",
		"EpistleDiskLow",
		"EpistleCertificateExpiring",
		"EpistleDown",
		"EpistleAuthFailures",
	] {
		assert!(ALERTS.contains(&format!("alert: {alert}\n")), "{alert}");
	}
}

#[tokio::test]
async fn the_documentation_lists_every_metric() {
	for name in exported().await {
		assert!(CONFIGURATION.contains(&format!("`{name}`")), "{name}");
	}
}
