//! The web panel shares the api listener's port with the JMAP listener, so
//! a stack that runs it cannot give JMAP up without breaking the webmail.
//! This module tells the listener commands when that applies.

use std::path::Path;

/// Whether the compose file of the installation at `data_dir` runs the web
/// panel. A missing, unreadable or invalid file answers `false`.
pub(super) fn runs_panel(data_dir: &Path) -> bool {
	let compose = crate::cli::init::compose_file_path(data_dir);
	let Ok(Some(bytes)) = crate::cli::init::compose_read::read(&compose) else {
		return false;
	};
	serde_json::from_slice::<serde_json::Value>(&bytes)
		.is_ok_and(|document| document["services"]["panel"].is_object())
}

/// Printed when a change to JMAP would leave the panel's webmail without it.
pub(super) const WARNING: &str = r#"warning: the web panel is part of this stack and its webmail calls JMAP on the api listener's port, so this change leaves the webmail without service. To give it back, edit the configuration file: delete the [[listeners]] entry of kind "jmap" if there is one, add "jmap" to [api] surfaces or delete that line, and run `epistle stack restart mail`."#;
