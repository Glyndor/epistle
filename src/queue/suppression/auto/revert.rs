//! Putting the tenant lists back in the layout releases before the
//! identifiers read, for a rollback.

use std::fmt::Write as _;
use std::io;

use super::super::SuppressionList;
use crate::tenant_ids::{TenantId, TenantIds};

impl SuppressionList {
	/// Give the tenant lists the layout of the releases before the
	/// identifiers: each folder `tenants/<identifier>/` moves to
	/// `tenants/<SHA-256 of the lower-case name>/`, and `tenants/map` names
	/// the tenant of each domain instead of giving its identifier. A folder
	/// whose name already has one is joined to it (the entry that blocks
	/// longer stays) and the identifier's folder goes to `tenants/orphans/`.
	///
	/// A rollback runs this with `mail` stopped, before the older binary is
	/// put in place: that binary looks a tenant's entries up by the digest of
	/// its name and takes a folder named by identifier for a stranger's. It
	/// can be run again after a failure, and the first start of the newer
	/// release undoes it (see [`SuppressionList::publish_tenants`]). Names
	/// come from the registry of the data directory; nothing is deleted. A
	/// map that names an identifier the registry does not hold stops it
	/// before anything is moved.
	pub fn restore_name_layout(&self) -> io::Result<()> {
		let names = TenantIds::live_names(&self.data_dir)?;
		// Everything that can fail on what is read comes before the first
		// move, so a refusal leaves the folders and the map as they were.
		let named = self.map_by_name(&names)?;
		for (id, name) in &names {
			let from = self.tenant_dir(*id);
			if !std::fs::symlink_metadata(&from).is_ok_and(|meta| meta.is_dir()) {
				continue;
			}
			let to = self.digest_dir(&name.to_ascii_lowercase());
			if std::fs::symlink_metadata(&to).is_ok() {
				super::folders::merge_markers(&self.data_dir, &from, &to)?;
				self.retire_tenant_dir(&from);
			} else {
				std::fs::rename(&from, &to)?;
			}
		}
		match named {
			Some(named) => self.replace_map(named),
			None => Ok(()),
		}
	}

	/// The text of `tenants/map` naming each tenant instead of giving its
	/// identifier, or none when there is no map. A line whose identifier
	/// `names` does not hold is an error: dropping it would take the domain
	/// out of its tenant's scope, and the older release would then let mail
	/// through to the addresses that tenant blocks.
	fn map_by_name(&self, names: &[(TenantId, String)]) -> io::Result<Option<String>> {
		let text = match std::fs::read_to_string(self.membership_file()) {
			Ok(text) => text,
			Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
			Err(error) => return Err(error),
		};
		let mut named = String::new();
		for (domain, owner) in text.lines().filter_map(|line| line.split_once('\t')) {
			let owner = match owner.parse::<TenantId>() {
				Ok(id) => match names.iter().find(|(held, _)| *held == id) {
					Some((_, name)) => name.to_ascii_lowercase(),
					None => {
						return Err(io::Error::new(
							io::ErrorKind::InvalidData,
							format!(
								"the suppression map names the tenant {id} of {domain}, \
								 and the registry does not hold it"
							),
						));
					}
				},
				Err(_) => owner.to_string(),
			};
			let _ = writeln!(named, "{domain}\t{owner}");
		}
		Ok(Some(named))
	}
}
