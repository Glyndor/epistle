//! The web panel depends on the api listener and on JMAP on its port, since
//! its webmail calls JMAP on the api listener's port. This module tells the
//! listener commands when a change to either one leaves the panel without
//! service.

use std::path::Path;

/// The generated compose file of the installation at `data_dir`, when it
/// exists and is JSON. A missing, unreadable or invalid file is `None`.
fn compose_document(data_dir: &Path) -> Option<serde_json::Value> {
	let compose = crate::cli::init::compose_file_path(data_dir);
	let Ok(Some(bytes)) = crate::cli::init::compose_read::read(&compose) else {
		return None;
	};
	serde_json::from_slice(&bytes).ok()
}

/// Whether the compose file of the installation at `data_dir` runs the web
/// panel. A missing, unreadable or invalid file answers `false`.
pub(super) fn runs_panel(data_dir: &Path) -> bool {
	compose_document(data_dir).is_some_and(|document| document["services"]["panel"].is_object())
}

/// The port the panel calls the api on, read from its `EPISTLE_API_URL`.
/// `None` when the variable is missing or does not end in a port number.
pub(super) fn called_port(data_dir: &Path) -> Option<u16> {
	let document = compose_document(data_dir)?;
	let url = document["services"]["panel"]["environment"]["EPISTLE_API_URL"].as_str()?;
	let url = url.strip_suffix('/').unwrap_or(url);
	url.rsplit_once(':')?.1.parse().ok()
}

/// Printed when a change to JMAP would leave the panel's webmail without it.
pub(super) const WARNING: &str = r#"warning: the web panel is part of this stack and its webmail calls JMAP on the api listener's port, so this change leaves the webmail without service. To give it back, edit the configuration file: delete the [[listeners]] entry of kind "jmap" if there is one, add "jmap" to [api] surfaces or delete that line, and run `sudo epistle stack restart mail`."#;

/// Printed when disabling the api listener takes the panel out of the stack.
pub(super) const API_OFF: &str = r#"warning: the web panel is part of this stack and calls the api listener, so this change leaves the panel without service, and the next stack update takes it out of the stack. To give it back, run `sudo epistle service enable api`, which uses the default port (move it again with `sudo epistle service set api --port` if you had changed it), and then `sudo epistle stack update`."#;

/// Printed when moving the api listener's port leaves the panel calling the old one.
pub(super) const API_MOVED: &str = r#"warning: the web panel is part of this stack and calls the api on another port, so it is without service until `sudo epistle stack update` writes the new one."#;
