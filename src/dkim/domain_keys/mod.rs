//! The key files of one hosted domain, made when the domain is added.
//!
//! Every hosted domain signs with a key of its own: a leaked key then signs
//! only as the domain it belongs to. The files sit under
//! `<data_dir>/keys/dkim/<domain>/`, `ed25519.pem` and, when the server
//! dual-signs, `rsa.pem`, and are named by a `[[dkim.domain]]` entry.
//!
//! The selectors are `own<day>` and `ownrsa<day>`. They are not the ones the
//! `[dkim]` key publishes (`s1` or whatever it is configured with, and the
//! `ed<day>` and `rsa<day>` the rotation makes), so publishing a domain's own
//! record never replaces the record the key it still signs with is published
//! under. `<day>` is the day the key was made, taken from the file when the
//! key already exists, so running the same step again names the same record.
//! Archived selectors are reserved, so recreating a domain never republishes
//! an old selector with a different key.

use std::path::{Path, PathBuf};

use super::{Signer, generate_key, generate_rsa_key};

/// The keys of one domain, as a `[[dkim.domain]]` entry names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainKeys {
	/// Ed25519 selector.
	pub selector: String,
	/// Ed25519 key file (PKCS#8 PEM).
	pub key_file: PathBuf,
	/// RSA selector and key file, when the server dual-signs.
	pub rsa: Option<(String, PathBuf)>,
}

/// The directory that holds `domain`'s key files. `domain` is a DNS name the
/// configuration already accepted; the directory is refused for a name that
/// could leave `keys/dkim`.
pub fn key_dir(data_dir: &Path, domain: &str) -> Result<PathBuf, String> {
	let name = domain.trim().to_ascii_lowercase();
	let safe = !name.is_empty()
		&& !name.starts_with('.')
		&& name
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
	if !safe || name.contains("..") {
		return Err(format!(
			"{domain:?} is not a domain name a key directory can carry"
		));
	}
	Ok(data_dir.join("keys").join("dkim").join(name))
}

/// Serialize domain additions and removals across processes, including their
/// key-directory changes. Never acquire it while holding it or a state lock.
/// The lock is released when the guard is dropped.
pub(crate) fn lifecycle_lock(data_dir: &Path) -> Result<crate::storage::lock::FileLock, String> {
	crate::storage::lock::FileLock::acquire(&data_dir.join(".dkim-lifecycle.lock"))
		.map_err(|error| error.to_string())
}

/// Archive a removed domain's complete key directory without replacing an
/// existing archive. The caller decides whether failure is fatal.
pub fn archive(
	data_dir: &Path,
	domain: &str,
	selectors: &[String],
	now: u64,
) -> Result<(), String> {
	let source = key_dir(data_dir, domain)?;
	use crate::util::fs_walk::{rooted, rooted_write};
	let metadata = match std::fs::symlink_metadata(&source) {
		Ok(metadata) => metadata,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
		Err(error) => return Err(error.to_string()),
	};
	if metadata.file_type().is_symlink() || !metadata.is_dir() {
		return Err(format!(
			"{} is a link or not a directory; refusing to move it",
			source.display()
		));
	}
	rooted::check_directories(data_dir, &source).map_err(|error| error.to_string())?;
	rooted_write::write_secret(data_dir, &source.join("retired"), b"")
		.map_err(|error| error.to_string())?;
	let mut history = selectors.to_vec();
	match rooted::read_to_string(data_dir, source.join("selectors")) {
		Ok(text) => history.extend(text.lines().map(str::to_owned)),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound && !selectors.is_empty() => {}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
			return Err(format!(
				"{} has no selectors history; move it by hand to keys/dkim/removed/ preserving its selectors file before adding the domain again",
				source.display()
			));
		}
		Err(error) => return Err(error.to_string()),
	}
	match rooted::read_to_string(data_dir, source.join("rotation.json")) {
		Ok(text) => {
			let state: super::rotate::RotationState =
				serde_json::from_str(&text).map_err(|error| {
					crate::storage::unparsable::unparsable(
						&source.join("rotation.json").display().to_string(),
						crate::storage::unparsable::json_place(&error),
					)
				})?;
			history.push(state.selector);
			history.extend(state.rsa.iter().map(|rsa| rsa.selector.clone()));
			if let Some(previous) = state.previous {
				history.push(previous.selector);
				history.extend(previous.rsa.iter().map(|rsa| rsa.selector.clone()));
			}
			if let Some(pending) = state.pending {
				history.push(pending.selector);
				history.extend(pending.rsa.iter().map(|rsa| rsa.selector.clone()));
			}
		}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => return Err(error.to_string()),
	}
	history.retain(|selector| !selector.is_empty());
	history.sort_unstable();
	history.dedup();
	rooted_write::write_secret(
		data_dir,
		&source.join("selectors"),
		history.join("\n").as_bytes(),
	)
	.map_err(|error| error.to_string())?;
	let removed = data_dir.join("keys/dkim/removed");
	rooted::check_directories(data_dir, &removed).map_err(|error| error.to_string())?;
	rooted_write::create_dir_all(data_dir, &removed).map_err(|error| error.to_string())?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(&removed, std::fs::Permissions::from_mode(0o700))
			.map_err(|error| error.to_string())?;
	}
	let timestamp = crate::clock::rfc3339(now).replace(['-', ':'], "");
	let name = source
		.file_name()
		.ok_or("missing DKIM domain directory name")?
		.to_string_lossy();
	let base = format!("{name}-{timestamp}");
	let mut suffix = 0_u64;
	loop {
		let target = removed.join(if suffix == 0 {
			base.clone()
		} else {
			format!("{base}-{suffix}")
		});
		// Reserve the name atomically. On Unix rename can replace this empty
		// directory, but no directory belonging to an earlier archive is used.
		if !rooted_write::create_dir(data_dir, &target).map_err(|error| error.to_string())? {
			suffix += 1;
			continue;
		}
		rooted_write::rename(data_dir, &source, &target).map_err(|error| error.to_string())?;
		sync_dir(&removed).map_err(|error| error.to_string())?;
		sync_dir(source.parent().ok_or("missing DKIM key directory")?)
			.map_err(|error| error.to_string())?;
		return Ok(());
	}
}

/// Include every selector kept with this domain's archived keys. Read errors
/// fail closed: otherwise a new key could replace an old selector's DNS TXT.
pub(crate) fn with_archived_selectors(
	data_dir: &Path,
	domain: &str,
	reserved: &[String],
) -> Result<Vec<String>, String> {
	let source = key_dir(data_dir, domain)?;
	let name = source
		.file_name()
		.ok_or("missing DKIM domain directory name")?
		.to_string_lossy();
	let prefix = format!("{name}-");
	let mut found = reserved.to_vec();
	let entries = match crate::util::fs_walk::rooted::read_dir(
		data_dir,
		data_dir.join("keys/dkim/removed"),
	) {
		Ok(entries) => entries,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
		Err(error) => return Err(error.to_string()),
	};
	for entry in entries {
		let entry = entry.map_err(|error| error.to_string())?;
		if entry
			.file_name()
			.to_string_lossy()
			.strip_prefix(&prefix)
			.is_some_and(archive_suffix)
		{
			let path = entry.path();
			let text = match crate::util::fs_walk::rooted::read_to_string(
				data_dir,
				path.join("selectors"),
			) {
				Ok(text) => text,
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
					// An empty name reservation has no retired key or selector.
					if crate::util::fs_walk::rooted::read_dir(data_dir, &path)
						.map_err(|error| error.to_string())?
						.next()
						.is_none()
					{
						continue;
					}
					return Err(format!(
						"{} holds retired keys but no `selectors` file; write the selectors this \
						 domain used, one per line, into that file, or move the directory out of \
						 {} by hand; until then no key of this domain can be made, because a \
						 selector it already used could be published with another key",
						path.display(),
						data_dir.join("keys/dkim/removed").display()
					));
				}
				Err(error) => return Err(error.to_string()),
			};
			found.extend(text.lines().map(str::to_owned));
		}
	}
	found.sort_unstable();
	found.dedup();
	Ok(found)
}

fn archive_suffix(suffix: &str) -> bool {
	let bytes = suffix.as_bytes();
	bytes.len() >= 16
		&& bytes[8] == b'T'
		&& bytes[15] == b'Z'
		&& bytes[..8]
			.iter()
			.chain(&bytes[9..15])
			.all(u8::is_ascii_digit)
		&& (bytes.len() == 16
			|| (bytes.len() > 17
				&& bytes[16] == b'-'
				&& bytes[17..].iter().all(u8::is_ascii_digit)))
}

/// The day number a key file was made on, from its modification time.
fn made_on(file: &Path) -> Option<u64> {
	let modified = std::fs::metadata(file).ok()?.modified().ok()?;
	let seconds = modified
		.duration_since(std::time::UNIX_EPOCH)
		.ok()?
		.as_secs();
	Some(seconds / 86_400)
}

/// The day number of `now`, epoch seconds.
fn day(now: u64) -> u64 {
	now / 86_400
}

/// The first selector `<prefix><day>` that is not in `reserved`
/// (`<prefix><day>x2`, `x3`, ... after it). A selector a key is still
/// published under must not be the name of a new key's record: publishing it
/// would replace the TXT of the key that is signing.
pub(crate) fn free_selector(prefix: &str, day: u64, reserved: &[String]) -> String {
	let taken = |name: &str| reserved.iter().any(|r| r.eq_ignore_ascii_case(name));
	let mut candidate = format!("{prefix}{day}");
	let mut n = 2;
	while taken(&candidate) {
		candidate = format!("{prefix}{day}x{n}");
		n += 1;
	}
	candidate
}

/// Every selector the `[dkim]` key is published under or is being moved
/// to: the configured pair, the one in service, and the ones a rotation has
/// pending or is retiring. A new key never takes one of these names.
pub fn reserved_selectors(config: &crate::config::Config) -> Result<Vec<String>, String> {
	let Some(dkim) = &config.dkim else {
		return Ok(Vec::new());
	};
	let mut found = vec![dkim.selector.clone()];
	found.extend(dkim.rsa_selector.clone());
	let active =
		super::rotate::active_ed25519(dkim, &config.data_dir).map_err(|error| error.to_string())?;
	found.push(active.selector);
	if let Some(rsa) =
		super::rotate::active_rsa(dkim, &config.data_dir).map_err(|error| error.to_string())?
	{
		found.push(rsa.selector);
	}
	if let Some(state) =
		super::rotate::read_state(&config.data_dir).map_err(|error| error.to_string())?
	{
		for named in [state.previous.as_ref().map(|p| (&p.selector, &p.rsa))]
			.into_iter()
			.flatten()
		{
			found.push(named.0.clone());
			found.extend(named.1.iter().map(|rsa| rsa.selector.clone()));
		}
		if let Some(pending) = &state.pending {
			found.push(pending.selector.clone());
			found.extend(pending.rsa.iter().map(|rsa| rsa.selector.clone()));
		}
	}
	Ok(found)
}

/// Make the directory entries of `dir` durable: the file system may keep a new
/// or removed name in memory until something syncs the directory, and a
/// configuration that names the key must not outlive the key's name.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
	std::fs::File::open(dir)?.sync_all()
}

/// Write `pem` to `path` only if nothing is there: the key is installed with a
/// hard link, which refuses to replace a file, so two runs that both found the
/// path empty cannot swap one another's key. `Ok(false)` when a key was already
/// there; it is then the one to use. The directory is synced after the link and
/// after the staged name is removed, before the key counts as installed.
fn install_new(path: &Path, pem: &str) -> Result<bool, String> {
	install_new_with(path, pem, sync_dir)
}

/// [`install_new`] with the directory sync supplied, so a test can see when it
/// is asked for.
fn install_new_with(
	path: &Path,
	pem: &str,
	sync: impl Fn(&Path) -> std::io::Result<()>,
) -> Result<bool, String> {
	let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("key");
	let staged = path.with_file_name(format!(".{name}.{}.new", uuid::Uuid::now_v7()));
	let dir = path.parent().unwrap_or(Path::new("."));
	crate::storage::write_secret(&staged, pem.as_bytes())
		.map_err(|error| format!("cannot write {}: {error}", path.display()))?;
	let linked = std::fs::hard_link(&staged, path);
	let removed = std::fs::remove_file(&staged);
	let installed = match linked {
		Ok(()) => true,
		Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
		Err(error) => return Err(format!("cannot write {}: {error}", path.display())),
	};
	if installed {
		sync(dir).map_err(|error| format!("cannot sync {}: {error}", dir.display()))?;
	} else if removed.is_ok() {
		let _ = sync(dir);
	}
	if installed && let Err(error) = removed {
		// The key is in place under its name; a staged copy that could not be
		// removed is only a stray file.
		tracing::warn!(%error, "cannot remove a staged DKIM key copy");
	}
	Ok(installed)
}

/// Create `dir` readable by its owner only.
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
	let mut builder = std::fs::DirBuilder::new();
	builder.recursive(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::DirBuilderExt;
		builder.mode(0o700);
	}
	builder.create(dir)
}

/// The keys [`ensure`] would name for `domain` today, without touching the
/// file system: what a dry run shows.
pub fn planned(
	data_dir: &Path,
	domain: &str,
	dual_signing: bool,
	now: u64,
	reserved: &[String],
) -> Result<DomainKeys, String> {
	let dir = key_dir(data_dir, domain)?;
	let reserved = with_archived_selectors(data_dir, domain, reserved)?;
	Ok(DomainKeys {
		selector: free_selector("own", day(now), &reserved),
		key_file: dir.join("ed25519.pem"),
		rsa: dual_signing.then(|| {
			(
				free_selector("ownrsa", day(now), &reserved),
				dir.join("rsa.pem"),
			)
		}),
	})
}

/// Make `domain`'s key files, or take the ones already there. A key file
/// that exists must load: one that does not is an error, never replaced, so
/// a damaged key is not silently swapped for one nobody has published.
/// `created` lists the files this call wrote, for the caller to remove when a
/// later step fails.
pub fn ensure(
	data_dir: &Path,
	domain: &str,
	dual_signing: bool,
	now: u64,
	reserved: &[String],
) -> Result<(DomainKeys, Vec<PathBuf>), String> {
	let dir = key_dir(data_dir, domain)?;
	let reserved = with_archived_selectors(data_dir, domain, reserved)?;
	private_dir(&dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
	let mut created = Vec::new();
	let ed_file = dir.join("ed25519.pem");
	if !ed_file.exists() {
		let (pem, _) = generate_key().map_err(|error| error.to_string())?;
		if install_new(&ed_file, &pem)? {
			created.push(ed_file.clone());
		}
	}
	// A key that is there, made by this run or by another, must load.
	Signer::load("check", &ed_file)
		.map_err(|error| format!("{} does not load: {error}", ed_file.display()))?;
	// Read back from the file, so the first run and every later one agree.
	let selector = free_selector("own", made_on(&ed_file).unwrap_or(day(now)), &reserved);
	let rsa = if dual_signing {
		let rsa_file = dir.join("rsa.pem");
		if !rsa_file.exists() {
			let (pem, _) = generate_rsa_key(2048).map_err(|error| error.to_string())?;
			match install_new(&rsa_file, &pem) {
				Ok(true) => created.push(rsa_file.clone()),
				Ok(false) => {}
				Err(error) => {
					remove(&created);
					return Err(error);
				}
			}
		}
		super::rsa_record_value(&rsa_file)
			.map_err(|error| format!("{} does not load: {error}", rsa_file.display()))?;
		let rsa_day = made_on(&rsa_file).unwrap_or(day(now));
		Some((free_selector("ownrsa", rsa_day, &reserved), rsa_file))
	} else {
		None
	};
	let mut selectors = vec![selector.clone()];
	selectors.extend(rsa.iter().map(|(selector, _)| selector.clone()));
	crate::storage::write_secret(&dir.join("selectors"), selectors.join("\n").as_bytes())
		.map_err(|error| error.to_string())?;
	Ok((
		DomainKeys {
			selector,
			key_file: ed_file,
			rsa,
		},
		created,
	))
}

/// Remove key files a failed step leaves behind. Best effort: a file that is
/// already gone is what was wanted.
pub fn remove(files: &[PathBuf]) {
	for file in files {
		if let Err(error) = std::fs::remove_file(file)
			&& error.kind() != std::io::ErrorKind::NotFound
		{
			tracing::warn!(%error, file = %file.display(), "cannot remove a DKIM key file that was not used");
		}
	}
}

#[cfg(test)]
mod tests;
