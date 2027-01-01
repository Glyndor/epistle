//! What the checks print is published or compared, so no value they carry
//! holds a private key or a path of the server.

use super::zone::{Zone, config};
use crate::dns::verify::{Plan, report_json, verify};

#[tokio::test]
async fn no_expected_value_holds_a_private_key_or_a_path_of_the_server() {
	let dir = tempfile::tempdir().expect("directory");
	let config = config(dir.path(), "");
	let plan = Plan::of(&config, &config.domains, true).expect("plan");
	let data_dir = dir.path().to_string_lossy().into_owned();

	let expected = plan
		.host
		.iter()
		.flat_map(|host| &host.wanted)
		.chain(plan.domains.iter().flat_map(|domain| &domain.wanted))
		.filter_map(|wanted| wanted.expected.as_deref().map(|value| (wanted, value)));
	for (wanted, value) in expected {
		let name = &wanted.name;
		assert!(!value.contains("PRIVATE KEY"), "{name}: {value}");
		assert!(!value.contains("-----BEGIN"), "{name}: {value}");
		assert!(!value.contains(&data_dir), "{name}: {value}");
		assert!(!value.contains("dkim.pem"), "{name}: {value}");
		assert!(!value.contains("/keys/"), "{name}: {value}");
	}

	let body = report_json(&verify(&plan, &Zone::default()).await).to_string();
	assert!(
		!body.contains(&data_dir),
		"the report names the data folder"
	);
	assert!(
		!body.contains("PRIVATE KEY"),
		"the report holds a private key"
	);
}
