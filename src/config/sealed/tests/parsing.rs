use super::*;

/// The settings `visit` finds in `text`.
fn slots(text: &str) -> Vec<(String, SlotKind)> {
	let mut document: toml_edit::DocumentMut = text.parse().expect("toml");
	let mut found = Vec::new();
	visit(&mut document, &mut |slot, _| {
		found.push((slot.name.to_string(), slot.kind));
	});
	found
}

#[test]
fn a_secret_written_as_a_dotted_key_is_one_setting() {
	assert_eq!(
		slots("webhook.secret = \"hook-value\"\n"),
		[("webhook.secret".to_string(), SlotKind::Value)]
	);
}

#[test]
fn a_secret_in_an_array_of_inline_tables_is_named_by_its_place() {
	assert_eq!(
		slots("dns = [{ provider = \"cloudflare\", zone = \"z\", token = \"t\" }]\n"),
		[("dns[0].token".to_string(), SlotKind::Value)]
	);
}

#[test]
fn an_empty_value_is_not_a_secret() {
	assert!(!carries_secret("webhook.secret", ""));
	assert!(!carries_secret("database.url", ""));
}

#[test]
fn a_document_the_parser_refuses_is_an_error_and_not_a_configuration() {
	let (dir, _key, _crypto) = keyed();
	let config = load(
		dir.path(),
		&format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n",
			dir.path()
		),
	)
	.expect("config");
	let refused = "webhook = { secret = \"enc:v1:held\"\n";

	let error = open_loaded(config, refused, refused, &dir.path().join("mail.toml"))
		.expect_err("handed on")
		.to_string();

	assert!(error.contains("mail.toml"), "{error}");
	assert!(error.contains("cannot be opened"), "{error}");
	assert!(!error.contains("enc:v1:held"), "{error}");
}
