//! Reading and writing the registry: the pass `serve` runs at startup, the
//! reads everything else makes, and the rename the operator asks for.

use std::io;
use std::path::{Path, PathBuf};

use super::registry::{self, Registry};
use super::{TenantId, TenantIds};
use crate::config::Tenant;
use crate::storage::lock::{FileLock, create_private};

/// What [`TenantIds::assign`] changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Assigned {
	/// Tenants that held no identifier and got their first.
	pub created: usize,
	/// Registry entries retired because their tenant is no longer in the
	/// configuration.
	pub retired: usize,
}

impl Assigned {
	/// Whether the pass changed anything.
	pub fn changed(&self) -> bool {
		self.created + self.retired > 0
	}
}

/// The lock file of the registry: a sibling of the file, because the rename
/// that writes the registry replaces its inode.
fn lock_path(data_dir: &Path) -> PathBuf {
	data_dir.join(".tenant-ids.lock")
}

/// Take the lock of the registry of `data_dir`.
fn lock(data_dir: &Path) -> io::Result<FileLock> {
	let path = lock_path(data_dir);
	create_private(&path)?;
	FileLock::acquire(&path)
}

/// The identifiers `registry` holds for `tenants`, in their order. A named
/// tenant the registry does not list gets the identifier its name derives
/// and an unnamed one the identifier its position derives; neither is
/// stored.
fn from_registry(registry: &Registry, tenants: &[Tenant]) -> TenantIds {
	let ids = tenants
		.iter()
		.enumerate()
		.map(|(position, tenant)| match &tenant.name {
			Some(name) => registry
				.live(name)
				.map_or_else(|| TenantId::derived_named(name), |entry| entry.id),
			None => TenantId::at_position(position),
		})
		.collect();
	TenantIds { ids }
}

impl TenantIds {
	/// Give every named tenant of `tenants` an identifier that holds, and
	/// retire the registry entry of every tenant that is gone: what `serve`
	/// runs once at start. A name the registry lists keeps its identifier;
	/// any other gets a new one; an entry whose name is not in `tenants` is
	/// retired and never given again, so a tenant that comes back under the
	/// same name is a new tenant.
	///
	/// A registry that is already in order is not written. The pass runs under
	/// the lock `.tenant-ids.lock`, so a second process cannot assign
	/// different identifiers to the same names. An error leaves the registry
	/// as it was; the caller must not start on identifiers it could not
	/// store, because every list kept by identifier would be taken for
	/// another tenant's.
	pub fn assign(data_dir: &Path, tenants: &[Tenant]) -> io::Result<(TenantIds, Assigned)> {
		let path = registry::path(data_dir);
		let named: Vec<&str> = tenants
			.iter()
			.filter_map(|tenant| tenant.name.as_deref())
			.collect();
		// Nothing to record and nothing recorded: no file and no lock.
		if named.is_empty() && !path.exists() {
			return Ok((TenantIds::derived(tenants), Assigned::default()));
		}
		std::fs::create_dir_all(data_dir)?;
		let _lock = lock(data_dir)?;
		let mut registry = Registry::load(&path)?;
		let (created, retired) = registry.reconcile(&named, &registry::now());
		let done = Assigned { created, retired };
		if done.changed() {
			registry.save(&path)?;
		}
		Ok((from_registry(&registry, tenants), done))
	}

	/// The identifiers the registry holds for `tenants` now, read without
	/// writing anything. A tenant the registry does not list (the server has
	/// not started with it yet) and a registry that cannot be read give the
	/// derived identifier, which names no list that exists.
	pub fn resolve(data_dir: &Path, tenants: &[Tenant]) -> TenantIds {
		match Registry::load(&registry::path(data_dir)) {
			Ok(registry) => from_registry(&registry, tenants),
			Err(error) => {
				tracing::warn!(%error, "tenant identifiers cannot be read; none is stored for this run");
				TenantIds::derived(tenants)
			}
		}
	}

	/// The identifier of the tenant called `name`, read from the registry of
	/// `data_dir`: the entry spelled exactly so, or else one that differs only
	/// in the case of ASCII letters. A name the registry does not list gets the
	/// identifier its name derives, which names no list that exists. An error
	/// is a registry that cannot be read.
	pub fn id_of_name(data_dir: &Path, name: &str) -> io::Result<TenantId> {
		let registry = Registry::load(&registry::path(data_dir))?;
		Ok(registry
			.find_loose(name)
			.map_or_else(|| TenantId::derived_named(name), |entry| entry.id))
	}

	/// The identifier and the name of every tenant that holds one now, read
	/// from the registry of `data_dir`, in the order it lists them. An error
	/// is a registry that cannot be read.
	pub fn live_names(data_dir: &Path) -> io::Result<Vec<(TenantId, String)>> {
		let registry = Registry::load(&registry::path(data_dir))?;
		Ok(registry
			.tenants
			.iter()
			.filter(|entry| !registry.is_tombstoned(entry.id))
			.map(|entry| (entry.id, entry.name.clone()))
			.collect())
	}

	/// Rename the tenant `from` to `to` in the registry and keep its
	/// identifier, so what is kept by identifier (its suppression list, its
	/// counters) stays with it. Returns the identifier. With `dry_run` it
	/// checks and answers the same, and writes nothing.
	///
	/// Refused when `from` holds no identifier, or when `to` already does:
	/// the server started with `to` in `mail.toml` before this ran, took `to`
	/// for a new tenant and retired `from`, which cannot be undone here.
	pub fn rename(data_dir: &Path, from: &str, to: &str, dry_run: bool) -> io::Result<TenantId> {
		let path = registry::path(data_dir);
		let _lock = lock(data_dir)?;
		let mut registry = Registry::load(&path)?;
		if registry.live(to).is_some() {
			return Err(io::Error::new(
				io::ErrorKind::AlreadyExists,
				format!("a tenant named \"{to}\" already holds an identifier"),
			));
		}
		let Some(id) = registry.live(from).map(|entry| entry.id) else {
			return Err(io::Error::new(
				io::ErrorKind::NotFound,
				format!("no tenant named \"{from}\" holds an identifier"),
			));
		};
		if let Some(entry) = registry.tenants.iter_mut().find(|entry| entry.id == id) {
			entry.name = to.to_string();
		}
		if !dry_run {
			registry.save(&path)?;
		}
		Ok(id)
	}
}
