use super::*;

/// The watcher and the renewal write under the data directory: building the
/// stack as root must not start them.
#[tokio::test]
async fn building_the_tls_stack_starts_no_task_until_it_is_asked_to() {
	crate::tls::ensure_crypto_provider();
	let dir = tempfile::tempdir().expect("directory");
	let pair = rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("pair");
	let mut config: Config =
		toml::from_str("hostname = 'mail.example.org'\ndata_dir = '.'").expect("config");
	config.data_dir = dir.path().to_path_buf();
	let tls = crate::config::Tls {
		cert_file: dir.path().join("cert.pem"),
		key_file: dir.path().join("key.pem"),
		client_ca: None,
	};
	std::fs::write(&tls.cert_file, pair.cert.pem()).expect("certificate file");
	std::fs::write(&tls.key_file, pair.signing_key.serialize_pem()).expect("key file");
	config.tls = Some(tls);
	let acme = "directory_url = 'https://acme.invalid/directory'\ncontacts = ['admin@example.org']\ndomains = ['mail.example.org']";

	// The operator's own pair is watched; with [acme] it is renewed.
	for renews in [false, true] {
		config.acme = renews.then(|| toml::from_str(acme).expect("ACME"));
		let alive = || {
			tokio::runtime::Handle::current()
				.metrics()
				.num_alive_tasks()
		};
		let before = alive();

		let stack = build_tls_for(&config, ChallengeStore::new(), ServeRole::All).expect("stack");
		assert_eq!(
			alive(),
			before,
			"a task runs before the drop (renews: {renews})"
		);

		let renewal = stack.tasks.start();
		assert!(alive() > before, "nothing was started (renews: {renews})");
		assert_eq!(renewal.is_some(), renews);
	}
}
