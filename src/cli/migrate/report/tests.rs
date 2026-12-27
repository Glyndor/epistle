//! The end of a run counts as done only with no error and no folder held: a
//! held folder concludes the step as failed.

use super::*;

fn summary(held: Option<u32>) -> Summary {
	Summary {
		dry_run: false,
		folders: vec![FolderReport {
			held_uid: held,
			..FolderReport::default()
		}],
		skipped: Vec::new(),
		copied: 1,
		bytes: 0,
	}
}

#[test]
fn a_held_folder_or_an_error_ends_the_run_as_not_done() {
	assert!(succeeded(&summary(None), None));
	assert!(
		!succeeded(&summary(Some(7)), None),
		"a held folder is not done"
	);
	assert!(
		!succeeded(&summary(None), Some(&MigrateError::Timeout)),
		"an error is not done"
	);
}
