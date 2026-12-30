//! In a stack, a `[tls]` file outside what `compose.yaml` mounts is there on
//! the host and missing in the `mail` container.

use std::path::PathBuf;

use super::super::report::{Item, Level};
use crate::config::Config;
use crate::tls::access::{configured_files, hops};

/// The item naming the configured files `mail` cannot see, `None` when it
/// sees them all or there is no compose file to judge by.
pub(super) fn item(config: &Config) -> Option<Item> {
	let tls = config.tls.as_ref()?;
	let compose = crate::cli::init::compose_file_path(&config.data_dir);
	let text = crate::cli::regular::read::read_to_string(&compose).ok()?;
	let document: serde_json::Value = serde_json::from_str(&text).ok()?;
	let targets: Vec<PathBuf> = document["services"]["mail"]["volumes"]
		.as_array()
		.into_iter()
		.flatten()
		.filter_map(|volume| volume["target"].as_str())
		.map(PathBuf::from)
		.collect();
	let outside: Vec<String> = configured_files(tls, config.acme.is_some())
		.into_iter()
		.filter(|file| {
			hops(file)
				.iter()
				.any(|hop| !targets.iter().any(|target| hop.dir.starts_with(target)))
		})
		.map(|file| file.display().to_string())
		.collect();
	(!outside.is_empty()).then(|| {
		Item::new(
			"mounts",
			Level::Warn,
			format!(
				"outside the directories compose.yaml mounts in mail: {}; `sudo epistle stack \
				 update` adds a directory that holds only certificate files, never /etc, a home \
				 directory or one with other files in it",
				outside.join(", ")
			),
		)
	})
}
