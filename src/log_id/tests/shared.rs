use crate::log_id::{init, init_for_command};

/// A command installs the process key from a data directory, that directory
/// is then deleted, and another directory is opened in the same process. The
/// deleted one must not be written again, whichever test installed first.
#[test]
fn a_data_directory_deleted_after_the_install_is_not_written_again() {
	let gone = tempfile::tempdir().expect("tempdir");
	let gone_path = gone.path().to_path_buf();
	init_for_command(&gone_path).expect("install the process key");
	drop(gone);
	let other = tempfile::tempdir().expect("tempdir");
	init(other.path()).expect("the process key is already installed");
	assert!(
		!gone_path.exists(),
		"init wrote into the deleted data directory"
	);
}
