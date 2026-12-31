use super::*;

#[test]
fn the_check_is_on_by_default_and_reads_the_project_index() {
	let updates: Updates = toml::from_str("").expect("parse");
	assert!(updates.check);
	assert_eq!(updates.url, DEFAULT_URL);
	updates.validate().expect("the default is valid");
}

#[test]
fn a_mirror_must_be_a_public_https_url_without_credentials() {
	let with = |url: &str| Updates {
		check: true,
		url: url.to_string(),
	};
	with("https://mirror.example.org/releases.json")
		.validate()
		.expect("a mirror");
	for url in [
		"not a url",
		"http://mirror.example.org/releases.json",
		"https://user:secret@mirror.example.org/releases.json",
		"https://127.0.0.1/releases.json",
		"https://10.0.0.1/releases.json",
	] {
		assert!(with(url).validate().is_err(), "{url}");
	}
}
