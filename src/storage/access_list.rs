//! A file with an extended access list is not replaced by rename: the new file
//! would keep the mode and lose the list, and the group bits of that mode are
//! the mask of the list, not what the group itself was allowed.

use std::io;
use std::path::Path;

/// Refuse to replace the file at `path` when it has an extended access list.
/// A path with no file is accepted, and so is a filesystem with no lists.
#[cfg(target_os = "linux")]
pub(crate) fn refuse(path: &Path) -> io::Result<()> {
	use std::os::unix::ffi::OsStrExt;
	let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
	// SAFETY: both strings end in NUL, and a size of zero writes nothing.
	let size = unsafe {
		libc::getxattr(
			name.as_ptr(),
			c"system.posix_acl_access".as_ptr(),
			std::ptr::null_mut(),
			0,
		)
	};
	if size >= 0 {
		return Err(io::Error::other(format!(
			"{path} has an extended access list (ACL): replacing the file would drop the list \
			 and could give its group a permission it did not have. Remove the list with \
			 `setfacl -b {path}`, grant access with the owner, group and mode, and run the \
			 command again",
			path = path.display()
		)));
	}
	let error = io::Error::last_os_error();
	match error.raw_os_error() {
		Some(libc::ENODATA | libc::ENOTSUP | libc::ENOENT) => Ok(()),
		_ => Err(error),
	}
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn refuse(_path: &Path) -> io::Result<()> {
	Ok(())
}

/// Refuse to replace the file at `path` when its directory `dir` has a default
/// access list, which a file made there inherits.
#[cfg(target_os = "linux")]
pub(crate) fn refuse_default(dir: &Path, path: &Path) -> io::Result<()> {
	use std::os::unix::ffi::OsStrExt;
	let name = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
	// SAFETY: both strings end in NUL, and a size of zero writes nothing.
	let size = unsafe {
		libc::getxattr(
			name.as_ptr(),
			c"system.posix_acl_default".as_ptr(),
			std::ptr::null_mut(),
			0,
		)
	};
	if size >= 0 {
		return Err(default_list(dir, path));
	}
	let error = io::Error::last_os_error();
	match error.raw_os_error() {
		Some(libc::ENODATA | libc::ENOTSUP | libc::ENOENT) => Ok(()),
		_ => Err(error),
	}
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn refuse_default(_dir: &Path, _path: &Path) -> io::Result<()> {
	Ok(())
}

/// The refusal of [`refuse_default`].
#[cfg(target_os = "linux")]
fn default_list(dir: &Path, path: &Path) -> io::Error {
	io::Error::other(format!(
		"{dir} has a default access list (ACL): a file made in it inherits the list, so the \
		 replacement would give {path} an access it does not have now. Remove the default list \
		 with `setfacl -k {dir}` and run the command again",
		dir = dir.display(),
		path = path.display()
	))
}

/// Give `path` a list that lets one more user read it, so that its mode reads
/// `0640` while its group may do nothing. False where lists are not supported.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn grant_a_user(path: &Path) -> bool {
	set_list(path, c"system.posix_acl_access")
}

/// Give the directory `path` a default list, which files made in it inherit,
/// naming one more user. False where lists are not supported.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn grant_a_user_by_default(path: &Path) -> bool {
	set_list(path, c"system.posix_acl_default")
}

#[cfg(all(test, target_os = "linux"))]
fn set_list(path: &Path, attribute: &std::ffi::CStr) -> bool {
	use std::os::unix::ffi::OsStrExt;
	const NONE: u32 = u32::MAX;
	let mut value = 2u32.to_le_bytes().to_vec();
	// Owner, one user, group, mask, others: tag, permissions, id.
	for (tag, perm, id) in [
		(0x01u16, 6u16, NONE),
		(0x02, 4, 65534),
		(0x04, 0, NONE),
		(0x10, 4, NONE),
		(0x20, 0, NONE),
	] {
		value.extend(tag.to_le_bytes());
		value.extend(perm.to_le_bytes());
		value.extend(id.to_le_bytes());
	}
	let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path");
	// SAFETY: both strings end in NUL and `value` lives through the call.
	let done = unsafe {
		libc::setxattr(
			name.as_ptr(),
			attribute.as_ptr(),
			value.as_ptr().cast(),
			value.len(),
			0,
		)
	};
	if done == 0 {
		return true;
	}
	let error = io::Error::last_os_error();
	assert_eq!(error.raw_os_error(), Some(libc::ENOTSUP), "{error}");
	false
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
