//! Expiry settings reach each signer the server builds, including a rotated
//! per-domain signer.

use super::*;
use tracing::Level;

use crate::cli::trace::capture::{CapturedEvent, run_with_capture};

const RAW: &[u8] = b"From: a@example.org\r\nTo: b@example.net\r\n\r\nHi\r\n";

fn tags(text: &str) -> Vec<Vec<(String, String)>> {
	text.split("DKIM-Signature:")
		.skip(1)
		.map(|field| {
			field
				.replace("\r\n", "")
				.split(';')
				.filter_map(|part| part.split_once('='))
				.map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
				.collect()
		})
		.collect()
}

fn has_window(signature: &str, expiry: Option<u64>) {
	let parsed = tags(signature);
	assert_eq!(parsed.len(), 1, "{signature}");
	let value = |name: &str| {
		parsed[0]
			.iter()
			.find(|(key, _)| key == name)
			.map(|(_, value)| value.parse::<u64>().expect("numeric tag"))
	};
	match expiry {
		Some(seconds) => {
			let signed_at = value("t").expect("t=");
			assert_eq!(value("x"), Some(signed_at + seconds));
		}
		None => {
			assert_eq!(value("t"), None);
			assert_eq!(value("x"), None);
		}
	}
}

fn build(
	expiry: Option<u64>,
	rotated: bool,
) -> (tempfile::TempDir, std::io::Result<SplitCompanions>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let (pem, _) = crate::dkim::generate_key().expect("default key");
	std::fs::write(dir.path().join("default.key"), pem).expect("write default");
	let (pem, _) = crate::dkim::generate_key().expect("domain key");
	std::fs::write(dir.path().join("override.key"), pem).expect("write override");
	if rotated {
		let key_dir =
			crate::dkim::domain_rotate::state_dir(dir.path(), "example.net").expect("dir");
		std::fs::create_dir_all(&key_dir).expect("mkdir");
		let (pem, _) = crate::dkim::generate_key().expect("rotated key");
		let key_file = key_dir.join("own20000.pem");
		std::fs::write(&key_file, pem).expect("write rotated key");
		let state = crate::dkim::rotate::RotationState {
			selector: "own20000".into(),
			key_file,
			rotated_at: 20_000 * 86_400,
			previous: None,
			pending: None,
			rsa: None,
		};
		std::fs::write(
			key_dir.join(crate::dkim::domain_rotate::STATE_FILE),
			serde_json::to_vec(&state).expect("state json"),
		)
		.expect("write state");
	}
	let expiry_line = expiry
		.map(|seconds| format!("signature_expiry_secs = {seconds}\n"))
		.unwrap_or_default();
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org', 'example.net']\n[dkim]\nselector = 'mail'\nkey_file = {:?}\n{}[[dkim.domain]]\nname = 'example.net'\nselector = 'net'\nkey_file = {:?}\n",
		dir.path(),
		dir.path().join("default.key"),
		expiry_line,
		dir.path().join("override.key"),
	))
	.expect("config");
	let built = build_split_with_companions(
		&config,
		&Arc::new(Metrics::default()),
		DirectoryHandle::new(crate::smtp::directory::Directory::default()),
		MessageCrypto::disabled(),
	);
	(dir, built)
}

#[test]
fn expiry_reaches_the_default_domain_and_rotated_signers() {
	for expiry in [Some(86_400), None] {
		for rotated in [false, true] {
			let (_dir, built) = build(expiry, rotated);
			let companions = built.expect("build succeeds");
			let default = companions.dkim_signer.expect("default signer");
			has_window(
				&default
					.current()
					.sign("example.org", RAW)
					.expect("default signs"),
				expiry,
			);
			let domain = companions
				.domain_signers
				.iter()
				.find(|item| item.domain == "example.net")
				.expect("domain signer");
			let signer = domain.signer.current();
			if rotated {
				assert_eq!(signer.selector(), "own20000");
			}
			has_window(
				&signer.sign("example.net", RAW).expect("domain signs"),
				expiry,
			);
		}
	}
}

fn build_with_queue(queue: Option<u64>) -> (tempfile::TempDir, Vec<CapturedEvent>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let (pem, _) = crate::dkim::generate_key().expect("key");
	let key = dir.path().join("default.key");
	std::fs::write(&key, pem).expect("write key");
	let queue_line = queue
		.map(|secs| format!("queue_give_up_secs = {secs}\n"))
		.unwrap_or_default();
	let config: Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = {:?}\ndomains = ['example.org']\n{}[dkim]\nselector = 'mail'\nkey_file = {:?}\nsignature_expiry_secs = 3600\n",
		dir.path(), queue_line, key
	)).expect("config");
	let events = run_with_capture(|| {
		let result = build_split_with_companions(
			&config,
			&Arc::new(Metrics::default()),
			DirectoryHandle::new(crate::smtp::directory::Directory::default()),
			MessageCrypto::disabled(),
		);
		let error = result.as_ref().err().map(ToString::to_string);
		assert!(result.is_ok(), "build succeeds: {error:?}");
	});
	(dir, events)
}

#[test]
fn warns_when_expiry_is_shorter_than_the_default_give_up_window() {
	let (_dir, events) = build_with_queue(None);
	assert_eq!(
		events
			.iter()
			.filter(|event| event.level == Level::WARN)
			.count(),
		1,
		"{events:?}"
	);
	let warning = events
		.iter()
		.find(|event| event.level == Level::WARN)
		.expect("warning");
	let message = warning.fields.get("message").expect("message");
	assert!(message.contains("3600"), "{message}");
	assert!(
		message.contains(&crate::queue::schedule::DEFAULT_GIVE_UP_SECS.to_string()),
		"{message}"
	);
}

#[test]
fn matching_expiry_and_queue_window_has_no_warning() {
	let (_dir, events) = build_with_queue(Some(3600));
	assert!(
		!events.iter().any(|event| event.level == Level::WARN),
		"{events:?}"
	);
}
