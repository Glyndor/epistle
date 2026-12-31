//! The `[tls]` files another tool keeps outside the directories `mail`
//! already mounts: the directories to add, read-only.

use std::path::{Path, PathBuf};

use super::HOST_EPISTLE_PATH;
use crate::config::Tls;
use crate::tls::access::{configured_files, hops};

/// Directories that hold far more than a certificate: never mounted.
const BROAD: [&str; 9] = [
	"/etc", "/home", "/root", "/tmp", "/var", "/var/lib", "/var/tmp", "/srv", "/opt",
];

/// The extensions of certificate material.
const MATERIAL: [&str; 9] = [
	"pem", "crt", "cer", "der", "key", "csr", "p7b", "p12", "pfx",
];

/// What an ACME client writes beside a certificate, after its name.
const COMPANIONS: [&str; 3] = [".json", ".conf", ".csr.conf"];

/// Trees the container has of its own.
const SYSTEM: [&str; 3] = ["/proc", "/sys", "/dev"];

/// Where the stack mounts things of its own inside `mail`.
const TAKEN: [&str; 3] = ["/run/secrets", "/run/postgresql", "/run/clamav"];

/// The `(source, target)` of each directory to add for the configuration at
/// `config_path`: the ones the configured files and their symlinks go
/// through, outside the configuration directory and `data_dir`. Only a
/// directory of certificates is added: a mount shows `mail` everything in it,
/// so a home directory, or one holding any other file, is left out. So is a
/// directory that does not exist, since a bind without a source stops the
/// container from starting. `status` names the files left outside.
pub(super) fn mounts(config_path: &Path, data_dir: &Path) -> Vec<(PathBuf, PathBuf)> {
	let Ok(text) = crate::cli::regular::read::read_to_string(config_path) else {
		return Vec::new();
	};
	let Ok(value) = toml::from_str::<toml::Value>(&text) else {
		return Vec::new();
	};
	let Some(tls) = value
		.get("tls")
		.and_then(|section| section.clone().try_into::<Tls>().ok())
	else {
		return Vec::new();
	};
	let config_dir = config_path.parent().unwrap_or_else(|| Path::new("/"));
	let kept = [data_dir, config_dir, Path::new(HOST_EPISTLE_PATH)];
	// Mounting one of these, or a directory above what the stack mounts,
	// would expose or hide more than the certificate needs.
	let refused = |dir: &Path| {
		broad(dir)
			|| SYSTEM.iter().any(|system| dir.starts_with(system))
			|| TAKEN.iter().any(|taken| Path::new(taken).starts_with(dir))
			|| kept.iter().any(|path| path.starts_with(dir))
	};
	let files = configured_files(&tls, value.get("acme").is_some());
	let names: Vec<&str> = files
		.iter()
		.filter_map(|file| file.file_stem()?.to_str())
		.collect();
	let mut mounts: Vec<(PathBuf, PathBuf)> = Vec::new();
	for &file in &files {
		if !file.is_absolute() {
			continue;
		}
		for hop in hops(file) {
			let Some(source) = hop.source else {
				continue;
			};
			let mounted = hop.dir.starts_with(data_dir) || hop.dir.starts_with(config_dir);
			if mounted
				|| !source.is_dir()
				|| refused(&source)
				|| refused(&hop.dir)
				|| !dedicated(&source, &names)
			{
				continue;
			}
			if !mounts.iter().any(|(_, target)| *target == hop.dir) {
				mounts.push((source, hop.dir));
			}
		}
	}
	mounts
}

/// Whether `dir` is one of [`BROAD`] or the home directory of a user.
fn broad(dir: &Path) -> bool {
	BROAD.iter().any(|broad| dir == Path::new(broad)) || dir.parent() == Some(Path::new("/home"))
}

/// Whether `dir` holds certificate material and nothing else: no
/// subdirectory, no hidden file, and only files with the extension of a
/// certificate or a key, a `README`, or what an ACME client writes beside one
/// of the configured files, whose names without extension are `names`. A
/// directory that cannot be listed is not known to.
fn dedicated(dir: &Path, names: &[&str]) -> bool {
	let Ok(mut entries) = std::fs::read_dir(dir) else {
		return false;
	};
	entries.all(|entry| {
		let Ok(entry) = entry else {
			return false;
		};
		let Ok(kind) = entry.file_type() else {
			return false;
		};
		if kind.is_dir() {
			return false;
		}
		let name = entry.file_name();
		let Some(name) = name.to_str() else {
			return false;
		};
		let material = Path::new(name)
			.extension()
			.and_then(|extension| extension.to_str())
			.is_some_and(|extension| MATERIAL.contains(&extension));
		let companion = names.iter().any(|stem| {
			name.strip_prefix(stem)
				.is_some_and(|rest| COMPANIONS.contains(&rest))
		});
		!name.starts_with('.') && (name == "README" || material || companion)
	})
}

#[cfg(test)]
mod tests;
