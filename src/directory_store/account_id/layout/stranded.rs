//! Folders that may hold an account's mail while the account holds another
//! identifier, and what can be done about each one.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::path::Path;

use super::super::registry::{self, Registry};
use super::super::{AccountId, recorded, recover};
use super::holding::{Folders, Holding};
use super::{accounts_dir, read_record};
use crate::util::path_component::{BY_ID, is_container, linked_id};

/// A folder that is not linked, or that a kept link leads to.
pub(crate) struct Stranded {
	/// The account its record names.
	pub(crate) name: String,
	/// What it holds, and what the folder of the identifier held now does.
	pub(crate) folders: Folders,
	/// The shell command that moves it to the identifier the account holds,
	/// offered only while the folder of that identifier holds no message.
	pub(crate) command: Option<String>,
}

impl Stranded {
	/// What to tell the operator. The account is not named.
	pub(crate) fn report(&self) -> String {
		let (recorded, held) = (&self.folders.recorded, &self.folders.held);
		let Some(command) = &self.command else {
			return format!(
				"two folders record the same account name: {} and {}. One of them may belong to an earlier holder of the name, so a person has to decide and no command is offered; see \"Two folders with one name\" in docs/storage.md",
				recorded.describe(),
				held.describe()
			);
		};
		let left = if Path::new(&held.path).exists() {
			format!(
				". The empty folder of the identifier held now is left at '{}.new'",
				held.path
			)
		} else {
			String::new()
		};
		format!(
			"the folder {} records the name of an account that holds another identifier now, and {} is what that one has. Run it only if both are the same person's account. Stop `epistle serve`, run `{command}` and start it again{left}",
			recorded.describe(),
			held.describe()
		)
	}
}

/// What both registries list and retired, the local one and that of the
/// external directories.
pub(super) fn registry(data_dir: &Path) -> io::Result<Registry> {
	let mut known = Registry::load(&registry::path(data_dir))?;
	// One that cannot be read adds nothing here: recovery says so, and the
	// commands that read the records refuse on it.
	if let Ok(external) = Registry::load(&registry::external_path(data_dir)) {
		known.accounts.extend(external.accounts);
		known.tombstones.extend(external.tombstones);
	}
	Ok(known)
}

/// The links of `root` to the folder of a retired identifier, under a name
/// that no account of `expected` has: nothing else settles them, and a command
/// refuses the name while one is there.
pub(super) fn leftovers(
	root: &Path,
	registry: &Registry,
	expected: &HashMap<&str, AccountId>,
) -> io::Result<Vec<String>> {
	let mut found = Vec::new();
	for entry in std::fs::read_dir(root)? {
		let Ok(name) = entry?.file_name().into_string() else {
			continue;
		};
		if !expected.contains_key(name.as_str())
			&& linked_id(&root.join(&name))
				.and_then(|led| led.parse::<AccountId>().ok())
				.is_some_and(|led| registry.is_tombstoned(led))
		{
			found.push(name);
		}
	}
	Ok(found)
}

fn quoted(path: &Path) -> String {
	format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// What to tell the operator when `account-ids.toml` cannot be parsed.
pub(crate) fn repair(data_dir: &Path) -> String {
	let path = registry::path(data_dir);
	let aside = path.with_extension("toml.damaged");
	format!(
		"Restore it from a backup, or run `mv {} {}` and restart, which takes the identifiers back from the account folders",
		quoted(&path),
		quoted(&aside)
	)
}

/// Whether the folder `id` is known not to be the one of the account `name`:
/// it is gone, records another name, or its identifier is retired or listed
/// for another account.
pub(super) fn former(root: &Path, registry: &Registry, name: &str, id: &str) -> bool {
	let folder = root.join(BY_ID).join(id);
	let gone =
		std::fs::symlink_metadata(&folder).is_err_and(|error| error.kind() == ErrorKind::NotFound);
	let Ok(id) = id.parse::<AccountId>() else {
		return true;
	};
	gone || recover::is_retired(&folder)
		|| read_record(&folder).is_some_and(|recorded| recorded != name)
		|| registry.is_tombstoned(id)
		|| registry
			.accounts
			.iter()
			.any(|entry| entry.id == id && entry.name != name)
}

fn move_command(from: &Path, to: &Path) -> String {
	// An empty folder under the identifier held now is moved aside.
	let first = if std::fs::symlink_metadata(to).is_ok() {
		let mut kept = to.to_path_buf().into_os_string();
		kept.push(".new");
		format!("mv -T {} {} && ", quoted(to), quoted(Path::new(&kept)))
	} else {
		String::new()
	};
	format!(
		"{first}rm -f {} && mv -T {} {}",
		quoted(&from.join("account.id")),
		quoted(from),
		quoted(to)
	)
}

/// Every folder that may be of an account that holds another identifier.
pub(crate) fn stranded(data_dir: &Path) -> io::Result<Vec<Stranded>> {
	let Some(root) = accounts_dir(data_dir)?.filter(|root| is_container(root, BY_ID)) else {
		return Ok(Vec::new());
	};
	let registry = registry(data_dir)?;
	let held = recorded::recorded_ids(data_dir)?.ids;
	let mut found = Vec::new();
	for entry in std::fs::read_dir(root.join(BY_ID))? {
		let entry = entry?;
		let Ok(id) = entry.file_name().into_string() else {
			continue;
		};
		if id.parse::<AccountId>().is_err() || !entry.file_type()?.is_dir() {
			continue;
		}
		let Some(name) = read_record(&entry.path()) else {
			continue;
		};
		let Some((_, holds)) = held.iter().find(|(held, _)| *held == name) else {
			continue;
		};
		if holds.to_string() == id || former(&root, &registry, &name, &id) {
			continue;
		}
		let from = entry.path();
		let to = root.join(BY_ID).join(holds.to_string());
		let (old, held) = (Holding::of(&from), Holding::of(&to));
		let command = (held.messages == Some(0)).then(|| move_command(&from, &to));
		let folders = Folders {
			recorded: old,
			held,
			command_offered: command.is_some(),
		};
		found.push(Stranded {
			name,
			folders,
			command,
		});
	}
	found.sort_by(|a, b| {
		(&a.name, &a.folders.recorded.path).cmp(&(&b.name, &b.folders.recorded.path))
	});
	Ok(found)
}
