use super::*;

#[test]
fn parses_with_defaults() {
	let acme: Acme = toml::from_str(
		r#"
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
domains = ["mail.example.org"]
"#,
	)
	.expect("parse");
	assert_eq!(acme.renew_before_days, 30);
	assert!(acme.contacts.is_empty());
	assert_eq!(acme.domains, vec!["mail.example.org".to_string()]);
}

#[test]
fn rejects_unknown_keys() {
	let result: Result<Acme, _> = toml::from_str(
		"directory_url = \"https://x/dir\"\ndomains = [\"a.example\"]\nsurprise = true\n",
	);
	assert!(result.is_err());
}

#[test]
fn debug_masks_the_credentials_of_the_directory_url() {
	let password = "x".repeat(12);
	let token = "y".repeat(12);
	let acme: Acme = toml::from_str(&format!(
		"directory_url = \"https://user:{password}@ca.example.org/dir?token={token}\"\ndomains = [\"mail.example.org\"]\n"
	))
	.expect("parse");
	let shown = format!("{acme:?}");
	assert!(!shown.contains(&password), "the password is shown");
	assert!(!shown.contains(&token), "the token is shown");
	for part in ["https", "ca.example.org", "/dir"] {
		assert!(shown.contains(part), "{part} is missing");
	}
}
