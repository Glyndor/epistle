use super::super::dns_credentials::key_envs;
use super::{minimal_answers, render, render_for};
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

/// A route 53 secret or an OVH consumer key read from a variable reaches the
/// container that writes the zone, as the token variable does, and the
/// container that does not write it gets nothing.
#[test]
fn the_secret_and_consumer_key_variables_of_a_dns_entry_reach_the_holder() {
	let dir = tempfile::tempdir().unwrap();
	let mut answers = minimal_answers();
	answers.config_path = dir.path().join("mail.toml");
	std::fs::write(
		&answers.config_path,
		"hostname = 'mail.example.org'\n\
		 [[dns]]\nprovider = 'route53'\nzone = 'example.org'\naccess_key = 'AKIAEXAMPLE'\n\
		 secret_key_env = 'EPI_AWS_SECRET'\nhosted_zone_id = 'Z1'\n\
		 [[dns]]\nprovider = 'ovh'\nzone = 'client.net'\nendpoint = 'ovh-eu'\n\
		 consumer_key_env = 'EPI_OVH_CONSUMER'\n\
		 [[dns]]\nprovider = 'porkbun'\nzone = 'shop.net'\nsecret_key = 'inline-secret'\n",
	)
	.unwrap();
	let value = render(&answers, false);
	let mail = &value["services"]["mail"]["environment"];
	assert_eq!(mail["EPI_AWS_SECRET"], "${EPI_AWS_SECRET}");
	assert_eq!(mail["EPI_OVH_CONSUMER"], "${EPI_OVH_CONSUMER}");
	assert_eq!(mail["TZ"], "UTC");
	assert!(
		!value.to_string().contains("inline-secret"),
		"an inline secret is never written into the compose file"
	);

	answers.services.certs = true;
	let split = render(&answers, false);
	assert_eq!(
		split["services"]["certs"]["environment"]["EPI_AWS_SECRET"],
		"${EPI_AWS_SECRET}"
	);
	assert!(
		split["services"]["mail"]["environment"]
			.get("EPI_AWS_SECRET")
			.is_none(),
		"mail does not hold the credential once certs does"
	);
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
	let mounts = split["services"]["certs"]["volumes"].as_array().unwrap();
	assert!(
		mounts.contains(&mount("/etc/epistle/gcloud.token")),
		"{mounts:?}"
	);
	assert!(
		mounts.contains(&mount("/etc/epistle/gcloud-sa.json")),
		"{mounts:?}"
	);
	let mail = split["services"]["mail"]["volumes"].as_array().unwrap();
	assert!(
		!mail.contains(&mount("/etc/epistle/gcloud-sa.json")),
		"mail must not keep the credentials file once certs holds it: {mail:?}"
	);
}

#[test]
fn a_configuration_that_cannot_be_parsed_is_an_error_not_an_empty_list() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("mail.toml");
	std::fs::write(&path, "hostname = [\n").unwrap();
	assert!(
		key_envs(&path).is_err(),
		"no key variable is forwarded from a configuration that cannot be parsed"
	);
	assert!(
		key_envs(&dir.path().join("absent.toml"))
			.unwrap()
			.is_empty(),
		"an absent configuration names no key variable"
	);
}

#[test]
fn a_render_refuses_a_configuration_it_cannot_parse() {
	let dir = tempfile::tempdir().unwrap();
	let mut answers = minimal_answers();
	answers.config_path = dir.path().join("mail.toml");
	std::fs::write(&answers.config_path, "hostname = [\n").unwrap();
	assert!(
		render_for(&answers, false).is_err(),
		"the compose file is not rendered without the key variables it has to forward"
	);
}

/// A key variable named by two entries is forwarded once, and an entry that
/// names an empty one is refused, both by the reader and by a render, so no
/// empty variable name reaches the compose file.
#[test]
fn a_key_variable_is_listed_once_and_an_empty_one_is_refused() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("mail.toml");
	std::fs::write(
		&path,
		"hostname = 'mail.example.org'\n\
		 [[dns]]\nprovider = 'route53'\nzone = 'a.example'\nsecret_key_env = 'DNS_KEY'\n\
		 [[dns]]\nprovider = 'route53'\nzone = 'b.example'\nsecret_key_env = 'DNS_KEY'\n",
	)
	.unwrap();
	assert_eq!(key_envs(&path).unwrap(), ["DNS_KEY"]);

	std::fs::write(
		&path,
		"hostname = 'mail.example.org'\n\
		 [[dns]]\nprovider = 'route53'\nzone = 'a.example'\nsecret_key_env = ''\n",
	)
	.unwrap();
	let error = key_envs(&path).expect_err("an empty variable name");
	assert!(
		error.to_string().contains("empty secret_key_env"),
		"{error}"
	);

	let mut answers = minimal_answers();
	answers.config_path = path;
	assert!(
		render_for(&answers, false).is_err(),
		"the compose file is not rendered with an empty variable name"
	);
}
