//! Where this server stands against an index.

use super::{Index, Release, Version};

/// What an index says to a server of one version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Standing {
	/// The newest release, pre-releases left out.
	pub(crate) latest: Option<String>,
	/// Whether it is newer than this server.
	pub(crate) available: bool,
	/// The note of the newest release.
	pub(crate) note: String,
	/// The newest release this server lacks that fixes a security problem.
	pub(crate) security: Option<Release>,
	/// When the oldest such release was published, in Unix seconds.
	pub(crate) security_since: Option<u64>,
}

/// `index` as a server of version `current` reads it. A pre-release is never
/// offered. A `current` that does not parse is offered nothing.
pub(crate) fn standing(index: &Index, current: &str) -> Standing {
	let stable = |text: &str| Version::parse(text).filter(Version::is_stable);
	let latest = index
		.releases
		.iter()
		.map(|release| release.version.as_str())
		.chain([index.latest.as_str()])
		.filter_map(|text| stable(text).map(|version| (version, text)))
		.max_by(|a, b| a.0.cmp(&b.0));
	let Some(current) = Version::parse(current) else {
		return Standing::default();
	};
	let security: Vec<(Version, &Release)> = index
		.releases
		.iter()
		.filter(|release| release.security)
		.filter_map(|release| stable(&release.version).map(|version| (version, release)))
		.filter(|(version, _)| *version > current)
		.collect();
	let note = latest
		.as_ref()
		.and_then(|(_, text)| {
			index
				.releases
				.iter()
				.find(|release| release.version == *text)
		})
		.map(|release| release.note.clone())
		.unwrap_or_default();
	Standing {
		available: latest
			.as_ref()
			.is_some_and(|(version, _)| *version > current),
		latest: latest.map(|(_, text)| text.to_string()),
		note,
		security_since: security.iter().map(|(_, release)| release.released).min(),
		security: security
			.into_iter()
			.max_by(|a, b| a.0.cmp(&b.0))
			.map(|(_, release)| release.clone()),
	}
}
