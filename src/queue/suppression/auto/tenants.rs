//! The tenant scope of the suppression list: where each tenant's entries are
//! kept, which tenant owns a domain, and what happens to the list of a tenant
//! that left the configuration.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use super::super::DIR_MODE;
use super::super::{Suppressed, SuppressionList, digest_name, make_dir, read_entries};
use super::super::{remove_marker, write_marker};
use super::{ORPHANS, RuleTenant, Rules};
use crate::tenant_ids::{TenantId, TenantIds};

impl SuppressionList {
	/// The folder that keeps the entries of the tenant `tenant`.
	pub(super) fn tenant_dir(&self, tenant: TenantId) -> PathBuf {
		self.dir.join("tenants").join(tenant.to_string())
	}

	/// The folder an older release kept the entries of a tenant in: the
	/// SHA-256 of its lower-case name.
	fn digest_dir(&self, name: &str) -> PathBuf {
		self.dir.join("tenants").join(digest_name(name))
	}

	fn membership_file(&self) -> PathBuf {
		self.dir.join("tenants").join("map")
	}

	/// The tenant `domain` belongs to according to the last
	/// [`SuppressionList::publish_tenants`]; none when it is not listed, or
	/// when the map is the older kind, which named the tenant instead of
	/// giving its identifier.
	pub(super) fn tenant_of_domain(&self, domain: &str) -> Option<TenantId> {
		std::fs::read_to_string(self.membership_file())
			.ok()?
			.lines()
			.filter_map(|line| line.split_once('\t'))
			.find(|(listed, _)| *listed == domain)
			.and_then(|(_, tenant)| tenant.parse().ok())
	}

	/// Record which tenant owns which domain, from the configuration, and
	/// move the entries of every tenant that no longer exists to
	/// `tenants/orphans/`, kept for the operator. The check trusts this map,
	/// so a domain that left a tenant stops reaching that tenant's entries at
	/// once.
	///
	/// A folder an older release kept under the digest of a tenant's name is
	/// first moved to the folder of the tenant's identifier, when that one
	/// does not exist yet; one that cannot be moved, or that no tenant claims,
	/// goes to `tenants/orphans/` with the rest. Nothing is deleted.
	pub fn publish_tenants(&self, rules: &Rules) -> io::Result<()> {
		make_dir(&self.dir.join("tenants"))?;
		for tenant in &rules.tenants {
			self.adopt_digest_dir(tenant);
		}
		let text: String = rules
			.tenants
			.iter()
			.flat_map(|tenant| {
				tenant
					.domains
					.iter()
					.map(move |domain| format!("{domain}\t{}\n", tenant.id))
			})
			.collect();
		let staged = self
			.dir
			.join("tenants")
			.join(format!("map.{}.tmp", std::process::id()));
		write_marker(&staged, text)?;
		std::fs::rename(&staged, self.membership_file()).inspect_err(|_| {
			let _ = std::fs::remove_file(&staged);
		})?;
		let kept: Vec<String> = rules
			.tenants
			.iter()
			.map(|tenant| tenant.id.to_string())
			.collect();
		if let Ok(entries) =
			crate::util::fs_walk::rooted::read_dir(&self.data_dir, self.dir.join("tenants"))
		{
			for entry in entries.flatten() {
				let gone = entry.file_name().to_str().is_some_and(|name| {
					name != ORPHANS && !kept.iter().any(|folder| folder == name)
				});
				if gone && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
					self.retire_tenant_dir(&entry.path());
				}
			}
		}
		Ok(())
	}

	/// Move the folder an older release kept for `tenant` to the folder of
	/// its identifier. Nothing happens when there is no such folder or the new
	/// one exists already; a move that fails leaves the folder where it is,
	/// and [`SuppressionList::publish_tenants`] then retires it to
	/// `tenants/orphans/`.
	fn adopt_digest_dir(&self, tenant: &RuleTenant) {
		let old = self.digest_dir(&tenant.name);
		let new = self.tenant_dir(tenant.id);
		let is_dir = std::fs::symlink_metadata(&old).is_ok_and(|meta| meta.is_dir());
		if !is_dir || new.exists() {
			return;
		}
		match std::fs::rename(&old, &new) {
			Ok(()) => tracing::info!(
				tenant_id = %tenant.id,
				"moved the suppression list of a tenant to the folder of its identifier"
			),
			Err(error) => tracing::warn!(
				tenant_id = %tenant.id,
				%error,
				"could not move the suppression list of a tenant to the folder of its identifier"
			),
		}
	}

	/// Move the directory of a tenant that left the configuration into
	/// `tenants/orphans/`, under its own name (the identifier, or the digest
	/// an older release used) or, when that is taken, with a numeric suffix.
	/// The destination is reserved before the move, so two starts at once
	/// cannot take the same one. Nothing is deleted and nothing is
	/// overwritten; a move that fails leaves the directory where it is and is
	/// logged by that name only.
	fn retire_tenant_dir(&self, path: &Path) {
		let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
			return;
		};
		let orphans = self.dir.join("tenants").join(ORPHANS);
		if let Err(error) = make_dir(&orphans) {
			tracing::warn!(tenant_dir = name, %error, "could not keep the suppression list of a removed tenant");
			return;
		}
		// The destination is reserved with a directory of its own before the
		// move: `create_dir` fails when the name is taken, so two starts at
		// once cannot pick the same one. The reserved directory is empty and
		// ours, and `rename` replaces an empty directory.
		let mut suffix = 0u64;
		let target = loop {
			let candidate = if suffix == 0 {
				orphans.join(name)
			} else {
				orphans.join(format!("{name}.{suffix}"))
			};
			suffix += 1;
			let mut builder = std::fs::DirBuilder::new();
			#[cfg(unix)]
			std::os::unix::fs::DirBuilderExt::mode(&mut builder, DIR_MODE);
			match builder.create(&candidate) {
				Ok(()) => break candidate,
				Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
				Err(error) => {
					tracing::warn!(tenant_dir = name, %error, "could not keep the suppression list of a removed tenant");
					return;
				}
			}
		};
		match std::fs::rename(path, &target) {
			Ok(()) => {
				tracing::info!(
					tenant_dir = name,
					kept = %format!("suppression/tenants/orphans/{}", target.file_name().and_then(|n| n.to_str()).unwrap_or(name)),
					"kept the suppression list of a tenant that left the configuration"
				);
			}
			Err(error) => {
				// The reserved directory is ours and empty: take it away again.
				let _ = std::fs::remove_dir(&target);
				tracing::warn!(tenant_dir = name, %error, "could not move the suppression list of a removed tenant");
			}
		}
	}

	/// The identifier of the tenant called `name`, from the registry of the
	/// data directory (see [`TenantIds::id_of_name`]).
	fn tenant_named(&self, name: &str) -> io::Result<TenantId> {
		TenantIds::id_of_name(&self.data_dir, name)
	}

	/// Every entry of the tenant `tenant` (by name), with its date, reason and
	/// end, sorted. A name no tenant holds, and a registry that cannot be
	/// read, give none.
	pub fn entries_for_tenant(&self, tenant: &str) -> Vec<Suppressed> {
		match self.tenant_named(tenant) {
			Ok(id) => read_entries(&self.data_dir, &self.tenant_dir(id)),
			Err(error) => {
				tracing::warn!(%error, "cannot tell which tenant is meant; its suppression list is not read");
				Vec::new()
			}
		}
	}

	/// Every suppressed address of the tenant, sorted.
	pub fn list_for_tenant(&self, tenant: &str) -> Vec<String> {
		self.entries_for_tenant(tenant)
			.into_iter()
			.map(|entry| entry.address)
			.collect()
	}

	/// Remove an address from a tenant's list (idempotent).
	pub fn remove_for_tenant(&self, tenant: &str, address: &str) -> io::Result<()> {
		let id = self.tenant_named(tenant)?;
		remove_marker(&self.tenant_dir(id).join(digest_name(address)))
	}
}
