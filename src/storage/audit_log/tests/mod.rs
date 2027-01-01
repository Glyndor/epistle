//! The audit log on disk: what is written, what is pruned and how it is read
//! back.

use std::path::Path;

use super::day_number;

mod read;
mod write;

/// Noon UTC of the day `YYYY-MM-DD`, in epoch seconds.
pub(super) fn noon(day: &str) -> u64 {
	day_number(day).expect("a day") * 86_400 + 43_200
}

/// The lines of the file of `day` under `data_dir`.
pub(super) fn lines(data_dir: &Path, day: &str) -> Vec<String> {
	std::fs::read_to_string(data_dir.join("audit").join(format!("{day}.jsonl")))
		.expect("the file of the day")
		.lines()
		.map(str::to_string)
		.collect()
}
