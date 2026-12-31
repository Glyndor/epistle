//! Listing the entries of the queue, whole or a page at a time.

use std::collections::BinaryHeap;
use std::path::Path;
use std::time::Instant;

use uuid::Uuid;

use super::*;

/// The oldest entries of the queue after a position.
#[derive(Debug, Clone)]
pub struct Listed {
	/// Their ids, oldest first.
	pub ids: Vec<Uuid>,
	/// True when the queue holds entries after the last of them.
	pub more: bool,
}

impl FsSpool {
	/// List ids of all complete spooled messages, oldest first.
	pub fn list(&self) -> std::io::Result<Vec<Uuid>> {
		let mut ids = self.ids()?.collect::<std::io::Result<Vec<_>>>()?;
		// UUID v7 sorts chronologically.
		ids.sort();
		Ok(ids)
	}

	/// The `limit` oldest ids that come after `after` (from the start when
	/// there is none), and whether the queue holds more. The whole directory
	/// is walked, since its names come in no order, but no more than
	/// `limit + 1` ids are held at once, so the memory a page costs does not
	/// grow with the queue.
	pub fn list_after(&self, after: Option<Uuid>, limit: usize) -> std::io::Result<Listed> {
		// A max-heap: what is popped is the newest of those held.
		let mut kept = BinaryHeap::new();
		let mut more = false;
		for id in self.ids()? {
			let id = id?;
			if after.is_some_and(|anchor| id <= anchor) {
				continue;
			}
			kept.push(id);
			if kept.len() > limit {
				kept.pop();
				more = true;
			}
		}
		Ok(Listed {
			ids: kept.into_sorted_vec(),
			more,
		})
	}

	/// Every id of the queue, oldest first, or `None` when it holds more than
	/// `limit` or the walk of the directory reaches `deadline`: what was seen
	/// by then comes in no order, so it says nothing about the queue.
	pub fn list_within(
		&self,
		limit: usize,
		deadline: Instant,
	) -> std::io::Result<Option<Vec<Uuid>>> {
		let mut ids = Vec::new();
		for seen in self.directory()? {
			if Instant::now() >= deadline {
				return Ok(None);
			}
			let Some(id) = seen? else { continue };
			if ids.len() == limit {
				return Ok(None);
			}
			ids.push(id);
		}
		ids.sort();
		Ok(Some(ids))
	}

	/// The ids of the complete entries, in the order the directory gives them.
	fn ids(&self) -> std::io::Result<impl Iterator<Item = std::io::Result<Uuid>>> {
		Ok(self.directory()?.filter_map(Result::transpose))
	}

	/// One item per file of the directory: the id of a complete entry, `None`
	/// for any other file.
	fn directory(&self) -> std::io::Result<impl Iterator<Item = std::io::Result<Option<Uuid>>>> {
		let entries = crate::util::fs_walk::rooted::read_dir(
			&self.data_dir,
			self.path_in(Path::new(SpoolDir::New.name()))?,
		)?;
		Ok(entries.map(|entry| {
			let entry = entry?;
			if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
				return Ok(None);
			}
			let name = entry.file_name();
			let stem = name.to_str().and_then(|name| name.strip_suffix(".json"));
			Ok(stem.and_then(|stem| Uuid::parse_str(stem).ok()))
		}))
	}
}
