use super::{minimal_answers, render};
use crate::cli::init::answers::DnsAnswers;
use serde_json::json;

#[test]
fn dns_token_env_is_forwarded_by_interpolation() {
	let mut answers = minimal_answers();
	answers.dns = Some(DnsAnswers {
		provider: "cloudflare".into(),
		zone: "example.org".into(),
		token_env: Some("EPI_DNS_TOKEN".into()),
		..Default::default()
	});
	let value = render(&answers, false);
	assert_eq!(
		value["services"]["mail"]["environment"]["EPI_DNS_TOKEN"], "${EPI_DNS_TOKEN}",
		"DNS token environment must be forwarded without persisting its value"
	);
	assert_eq!(value["services"]["mail"]["environment"]["TZ"], "UTC");
}

#[test]
fn external_dns_token_file_is_visible_at_same_read_only_path() {
	let mut answers = minimal_answers();
	answers.dns = Some(DnsAnswers {
		provider: "cloudflare".into(),
		zone: "example.org".into(),
		token_file: Some("/secure/dns:prod/token".into()),
		..Default::default()
	});
	let value = render(&answers, false);
	let mounts = value["services"]["mail"]["volumes"].as_array().unwrap();
	assert!(mounts.contains(&json!({"type": "bind", "source": "/secure/dns:prod/token", "target": "/secure/dns:prod/token", "read_only": true, "bind": {"selinux": "Z"}})), "DNS token file must be mounted read-only at its configured path");
}

#[test]
fn managed_dns_secret_is_mounted_only_in_mail() {
	let dir = tempfile::tempdir().unwrap();
	let mut answers = minimal_answers();
	answers.data_dir = dir.path().join("data");
	let path = dir.path().join("secrets/dns_provider_token");
	answers.dns = Some(DnsAnswers {
		provider: "desec".into(),
		zone: "example.org".into(),
		token_file: Some(path.clone()),
		..Default::default()
	});
	let value = render(&answers, true);
	let mount = json!({"type":"bind", "source":path, "target":path, "read_only":true, "bind":{"selinux":"Z"}});
	assert!(
		value["services"]["mail"]["volumes"]
			.as_array()
			.unwrap()
			.contains(&mount)
	);
	for (name, service) in value["services"].as_object().unwrap() {
		if name != "mail" {
			assert!(!service.to_string().contains("dns_provider_token"));
		}
	}
	assert!(
		value["services"]["mail"]["environment"]
			.get("DNS_TOKEN")
			.is_none()
	);
}

/// A provider that reads a credential from a file of its own (the
/// service-account key of Google Cloud) needs it where the container that
/// writes the zone reads it, next to the token file, now that `certs` no
/// longer mounts the configuration directory the key may live in.
#[test]
fn the_credentials_file_of_a_provider_is_mounted_read_only_where_the_zone_is_written() {
	let dir = tempfile::tempdir().unwrap();
	let config = dir.path().join("mail.toml");
	std::fs::write(
		&config,
		"hostname = 'mail.example.org'\ndata_dir = '/var/lib/epistle'\n\
		 [dns]\nprovider = 'gcloud'\nzone = 'example.org'\n\
		 token_file = '/etc/epistle/gcloud.token'\n\
		 credentials_file = '/etc/epistle/gcloud-sa.json'\n",
	)
	.unwrap();
	let mount = |path: &str| json!({"type": "bind", "source": path, "target": path, "read_only": true, "bind": {"selinux": "Z"}});
	let mut answers = minimal_answers();
	answers.config_path = config;
	answers.dns = Some(DnsAnswers {
		provider: "gcloud".into(),
		zone: "example.org".into(),
		token_file: Some("/etc/epistle/gcloud.token".into()),
		..Default::default()
	});

	let whole = render(&answers, false);
	let mounts = whole["services"]["mail"]["volumes"].as_array().unwrap();
	assert!(
		mounts.contains(&mount("/etc/epistle/gcloud.token")),
		"{mounts:?}"
	);
	assert!(
		mounts.contains(&mount("/etc/epistle/gcloud-sa.json")),
		"{mounts:?}"
	);

	answers.services.certs = true;
	let split = render(&answers, false);
	for service in ["certs"] {
		let mounts = split["services"][service]["volumes"].as_array().unwrap();
		assert!(
			mounts.contains(&mount("/etc/epistle/gcloud.token")),
			"{mounts:?}"
		);
		assert!(
			mounts.contains(&mount("/etc/epistle/gcloud-sa.json")),
			"{mounts:?}"
		);
	}
	let mail = split["services"]["mail"]["volumes"].as_array().unwrap();
	assert!(
		!mail.contains(&mount("/etc/epistle/gcloud-sa.json")),
		"mail must not keep the credentials file once certs holds it: {mail:?}"
	);
}
