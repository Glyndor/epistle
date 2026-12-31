//! The command that upgrades the server with the package system of the host.

use std::path::Path;

/// The command for the host whose filesystem is at `root`, or `None` when the
/// server was not installed by a package system it knows.
pub(crate) fn upgrade_command(root: &Path) -> Option<&'static str> {
	if root.join("var/lib/dpkg/info/epistle.list").exists() {
		return Some("sudo apt update && sudo apt install --only-upgrade epistle");
	}
	// The local database names a directory `<package>-<version>`, and
	// `epistle-panel` is another package.
	let pacman = std::fs::read_dir(root.join("var/lib/pacman/local"))
		.into_iter()
		.flatten()
		.flatten()
		.any(|entry| {
			entry
				.file_name()
				.to_str()
				.and_then(|name| name.strip_prefix("epistle-"))
				.is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
		});
	if pacman {
		return Some("sudo pacman -Syu epistle");
	}
	if root.join("usr/bin/zypper").exists() {
		return Some("sudo zypper update epistle");
	}
	root.join("usr/bin/dnf")
		.exists()
		.then_some("sudo dnf upgrade epistle")
}
