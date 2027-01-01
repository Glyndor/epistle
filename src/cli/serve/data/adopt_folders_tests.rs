use super::*;

/// `alice` with an identifier and a folder under her name, beside a static
/// account called `by-id` that was given none.
#[tokio::test]
async fn an_account_called_by_id_without_an_identifier_keeps_every_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path();
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("inbox");
	std::fs::write(
		data.join("accounts.toml"),
		format!(
			"[[accounts]]\nid = '{}'\nname = 'alice'\naddresses = ['alice@example.org']\n\
			 password_hash = '$argon2id$placeholder'\n",
			crate::directory_store::AccountId::new(),
		),
	)
	.expect("accounts.toml");
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n\
		 [[accounts]]\nname = 'by-id'\naddresses = ['byid@example.org']\n\
		 password_hash = '$argon2id$placeholder'\n",
		data.display(),
	))
	.expect("config");
	let store = AccountStore::open(
		data,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts,
	)
	.expect("store")
	.into_shared();
	let listed = store.accounts_with_ids();
	assert_eq!(
		listed.len(),
		1,
		"alice alone holds an identifier: {listed:?}"
	);

	assert!(!pending(data, &store).await);
}
