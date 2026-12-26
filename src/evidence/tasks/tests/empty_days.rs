//! An empty day file that holds no record is named in the status and does
//! not hold mail.

use std::sync::Arc;

use super::base::{DAY, service, with_tsa};
use super::*;
use crate::evidence::chain::Chain;
use crate::evidence::day::Day;
use crate::evidence::test_support::{accepted, at};

#[tokio::test]
async fn an_empty_day_file_is_named_and_does_not_hold_mail() {
	let dir = tempfile::tempdir().expect("tempdir");
	let service = service(dir.path());
	let _tsa = with_tsa(dir.path(), at(DAY + 1, 1)).await;
	let chain = Chain::open(service.root()).expect("chain");
	chain.append_at(at(DAY, 1), accepted(1)).expect("append");
	let empty = Day(DAY - 1);
	std::fs::write(chain.day_file(empty), b"").expect("an empty day");
	let tasks = Tasks::new(Arc::clone(&service)).expect("tasks");
	let status = tasks.tick_following(at(DAY + 1, 1)).await;
	assert_eq!(status.held, None, "{:?}", status.errors);
	let named = format!(
		"empty day files tolerated, no record confirmed in them: {}",
		empty.name()
	);
	assert!(
		status.errors.iter().any(|error| error == &named),
		"{:?}",
		status.errors
	);
}
