//! Compaction, a damaged file and messages built to be expensive.

use super::*;
use crate::imap::threads::keys::Keys;

fn keys(id: &str) -> Keys {
	Keys::of(&message(id, "Plan", ""))
}

fn locked<T>(
	dir: &Path,
	work: impl FnOnce(&mut store::Store<'_>) -> std::io::Result<T>,
) -> std::io::Result<T> {
	store::with(
		dir,
		"alice",
		&MessageCrypto::disabled(),
		&Wait::default(),
		work,
	)
}

#[test]
fn a_record_is_dropped_only_after_two_listings_miss_its_message() {
	let (dir, crypto) = plain();
	let stays = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let path = file(dir.path(), "new").join(format!("{stays}.eml"));
	let aside = file(dir.path(), "aside");
	let compact = || locked(dir.path(), |store| store.compact_now(0)).expect("compact");
	std::fs::rename(&path, &aside).expect("away");
	compact();
	// Back before the second listing, as a message being moved is.
	std::fs::rename(&aside, &path).expect("back");
	compact();
	std::fs::rename(&path, &aside).expect("away");
	compact();
	assert!(
		locked(dir.path(), |store| Ok(store.get(stays)))
			.expect("get")
			.is_some()
	);
	compact();
	assert_eq!(saved(dir.path(), stays, &crypto), None);
}

#[test]
fn the_record_saved_first_is_the_oldest() {
	let (dir, crypto) = plain();
	// Made in one order, saved in the other.
	let later_id = Uuid::now_v7();
	let sooner_id = Uuid::now_v7();
	locked(dir.path(), |store| {
		store.assign(sooner_id, Some(&keys("s")))?;
		store.assign(later_id, Some(&keys("l")))?;
		store.compact_now(1)?;
		store.compact_now(1)
	})
	.expect("compact");
	assert_eq!(saved(dir.path(), sooner_id, &crypto), None);
	assert_eq!(saved(dir.path(), later_id, &crypto), Some(later_id));
}

#[test]
fn a_failed_compaction_does_not_change_the_answer() {
	let (dir, crypto) = plain();
	super::super::compact_often();
	// A link to itself cannot be listed, whoever asks.
	std::os::unix::fs::symlink("folders", file(dir.path(), "folders")).expect("link");
	for n in 0..20 {
		let id = Uuid::now_v7();
		let thread = locked(dir.path(), |store| {
			store.assign(id, Some(&keys(&n.to_string())))
		})
		.expect("the thread is saved, whatever the compaction does");
		assert_eq!(saved(dir.path(), id, &crypto), Some(thread));
	}
	assert!(locked(dir.path(), |store| store.compact_now(0)).is_err());
}

#[test]
fn a_damaged_lookup_file_is_rebuilt_from_the_messages() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	std::fs::write(
		file(dir.path(), ".thread_keys"),
		"thread-keys 1 other 0\nnot a line\n",
	)
	.expect("damage");
	forget_cache();
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(first));
}

#[test]
fn a_damaged_lookup_header_is_rebuilt_from_the_messages() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	std::fs::write(file(dir.path(), ".thread_keys"), "garbage\n").expect("damage");
	forget_cache();
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(first));
}

#[test]
fn hostile_references_cost_a_bounded_amount() {
	let (dir, crypto) = plain();
	let many = (0..10_000)
		.map(|n| format!("<r{n}@x>"))
		.collect::<Vec<_>>()
		.join(" ");
	let long = format!("<{}@x>", "a".repeat(100 * 1024));
	for (id, references) in [("many", many), ("long", long)] {
		append(dir.path(), &message(id, "Plan", &references), &crypto);
	}
	let lookup = std::fs::read_to_string(file(dir.path(), ".thread_keys")).expect("read");
	assert!(
		lookup.lines().all(|line| line.len() < 700),
		"16 references at most are saved"
	);
}

#[test]
fn a_loop_of_references_is_upgraded_once() {
	let (dir, crypto) = plain();
	let a = append(dir.path(), &message("a", "Plan", "<b@x>"), &crypto);
	let b = append(dir.path(), &message("b", "Plan", "<a@x>"), &crypto);
	let own = append(dir.path(), &message("c", "Plan", "<c@x>"), &crypto);
	forget_threads(dir.path());
	upgrade(
		dir.path(),
		&["alice".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	let thread = saved(dir.path(), a, &crypto).expect("thread");
	assert_eq!(saved(dir.path(), b, &crypto), Some(thread));
	assert_eq!(saved(dir.path(), own, &crypto), Some(own));
}

#[test]
fn a_cold_start_forgets_the_first_miss_so_the_record_needs_two_listings_again() {
	let (dir, crypto) = plain();
	let stays = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let path = file(dir.path(), "new").join(format!("{stays}.eml"));
	std::fs::rename(&path, file(dir.path(), "aside")).expect("away");
	locked(dir.path(), |store| store.compact_now(0)).expect("listing before the start");
	// The misses are kept in memory only: the listings count from the start.
	forget_cache();
	locked(dir.path(), |store| store.compact_now(0)).expect("first listing");
	let kept = locked(dir.path(), |store| Ok(store.get(stays))).expect("threads");
	assert_eq!(kept, Some(stays));
	locked(dir.path(), |store| store.compact_now(0)).expect("second listing");
	assert_eq!(saved(dir.path(), stays, &crypto), None);
}

#[test]
fn a_lookup_file_rebuilt_from_its_message_keeps_only_the_references_saved() {
	let (dir, crypto) = plain();
	let references = (0..100)
		.map(|n| format!("<r{n}@x>"))
		.collect::<Vec<_>>()
		.join(" ");
	let id = append(dir.path(), &message("1", "Plan", &references), &crypto);
	std::fs::remove_file(file(dir.path(), ".thread_keys")).expect("remove");
	assert_eq!(saved(dir.path(), id, &crypto), Some(id));
	let lookup = std::fs::read_to_string(file(dir.path(), ".thread_keys")).expect("read");
	let lines: Vec<&str> = lookup.lines().skip(1).collect();
	assert_eq!(lines.len(), 1, "{lookup}");
	assert!(lines[0].len() < 700, "{} bytes", lines[0].len());
}

#[test]
fn an_interrupted_line_at_the_end_of_the_threads_file_is_cut_before_the_next_record() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let path = file(dir.path(), ".threads");
	let whole = std::fs::metadata(&path).expect("stat").len();
	let mut text = std::fs::read(&path).expect("read");
	text.extend_from_slice(b"0190-cut");
	std::fs::write(&path, text).expect("write");
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(std::fs::metadata(&path).expect("stat").len(), whole);
	let second = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	assert_eq!(saved(dir.path(), second, &crypto), Some(first));
	let text = std::fs::read_to_string(&path).expect("read");
	assert!(!text.contains("0190-cut"), "{text}");
	assert!(text.ends_with('\n'));
}

#[test]
fn a_message_made_within_the_grace_is_not_judged_gone_by_a_listing() {
	let (dir, crypto) = plain();
	let grace = std::time::Duration::from_secs(3600);
	// Saved before its file is renamed into place: not on disk yet.
	let pending = Uuid::now_v7();
	locked(dir.path(), |store| {
		store.assign(pending, Some(&keys("p")))?;
		let stored = super::super::disk::walk(store.root);
		store.compact(&stored, usize::MAX, 0, grace)?;
		store.compact(&stored, usize::MAX, 0, grace)
	})
	.expect("listings within the grace");
	let kept = locked(dir.path(), |store| Ok(store.get(pending))).expect("get");
	assert_eq!(kept, Some(pending));
	locked(dir.path(), |store| {
		let stored = super::super::disk::walk(store.root);
		store.compact(&stored, usize::MAX, 0, std::time::Duration::ZERO)?;
		store.compact(&stored, usize::MAX, 0, std::time::Duration::ZERO)
	})
	.expect("listings without the grace");
	assert_eq!(saved(dir.path(), pending, &crypto), None);
}

#[test]
fn a_listing_judges_only_the_records_saved_before_its_cut() {
	let (dir, _crypto) = plain();
	let ids: Vec<Uuid> = (0..5).map(|_| Uuid::now_v7()).collect();
	let new = file(dir.path(), "new");
	std::fs::create_dir_all(&new).expect("new");
	for id in &ids[..3] {
		std::fs::write(new.join(format!("{id}.eml")), b"x").expect("message");
	}
	let no_grace = std::time::Duration::ZERO;
	locked(dir.path(), |store| {
		// A message id of its own each, so that each record names its own thread.
		for (n, id) in ids.iter().enumerate() {
			store.assign(*id, Some(&keys(&format!("p{n}"))))?;
		}
		let stored = super::super::disk::walk(store.root);
		// Records 4 and 5 are missed once, and only the first three are cut.
		store.compact(&stored, usize::MAX, 0, no_grace)?;
		store.compact(&stored, 3, 0, no_grace)
	})
	.expect("listings");
	for id in &ids[3..] {
		let kept = locked(dir.path(), |store| Ok(store.get(*id))).expect("get");
		assert_eq!(kept, Some(*id), "a record saved after the cut is kept");
	}
}
