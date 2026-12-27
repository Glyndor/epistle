//! The turn of a `/set` call on its account: one such call at a time per
//! account, from the check of its `ifInState` to its last change.
//!
//! The dispatcher takes the turn before a `/set` method runs and keeps it until
//! the method is answered, so two calls that name the same state cannot both
//! pass the check. An `Email/copy` takes the turns of its two accounts, the
//! source and the destination, and when they are one account it takes one. An
//! account the caller does not reach takes no turn: neither the destination nor
//! the source of a copy, nor the account of a `/set`, so the refusal of the
//! call does not wait on that account. The turn lives in this process only, and
//! it is not taken by IMAP, by a delivery or by another process: a change by one
//! of them between the check and the write is not waited for. An account is
//! named by the name the handlers see,
//! so an identifier and the name of one account give the same turn. An entry
//! exists only while a call holds the turn. A call that does not get the turn
//! within [`TURN_WAIT`] is answered `serverFail`, so a turn held by a call that
//! is stuck does not park the calls behind it.

use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;

/// How long a `/set` or `Email/copy` call waits for the turn of its accounts
/// before it is answered `serverFail`.
pub(crate) const TURN_WAIT: Duration = Duration::from_secs(30);

/// The accounts whose turn is held, and the wake-up for the calls that wait for
/// one of them.
#[derive(Default)]
pub(crate) struct SetLocks {
	taken: Mutex<HashSet<String>>,
	released: Condvar,
}

/// The turn of one account, held until it drops.
pub(crate) struct SetLock {
	locks: Arc<SetLocks>,
	account: String,
}

impl SetLock {
	/// Wait up to `wait` until no other call holds the turn of `account`, then
	/// hold it. `None` when the turn is still held at the deadline. The wait
	/// blocks the thread: callers on a runtime worker wrap it in
	/// [`crate::util::blocking::may_block`]. The calls of the dispatcher take
	/// their turns with [`SetLock::take_all`].
	#[cfg(test)]
	pub(crate) fn take(locks: &Arc<SetLocks>, account: &str, wait: Duration) -> Option<Self> {
		Self::take_until(locks, account, Instant::now() + wait)
	}

	/// The turns of `accounts`, each named once, or none of them. They are taken
	/// in the order of their names, so two calls that name the same accounts
	/// cannot each hold one that the other waits for. The deadline is shared:
	/// all of them are had within `wait`, or none is.
	pub(crate) fn take_all(
		locks: &Arc<SetLocks>,
		accounts: &[&str],
		wait: Duration,
	) -> Option<Vec<Self>> {
		let mut names = accounts.to_vec();
		names.sort_unstable();
		names.dedup();
		let deadline = Instant::now() + wait;
		names
			.into_iter()
			.map(|account| Self::take_until(locks, account, deadline))
			.collect()
	}

	/// The turn of `account`, as `take` has it, with the deadline given rather
	/// than the wait.
	fn take_until(locks: &Arc<SetLocks>, account: &str, deadline: Instant) -> Option<Self> {
		let mut taken = locks.taken.lock().unwrap_or_else(PoisonError::into_inner);
		while taken.contains(account) {
			let left = deadline.checked_duration_since(Instant::now())?;
			taken = locks
				.released
				.wait_timeout(taken, left)
				.unwrap_or_else(PoisonError::into_inner)
				.0;
		}
		taken.insert(account.to_string());
		Some(Self {
			locks: Arc::clone(locks),
			account: account.to_string(),
		})
	}
}

/// The accounts whose turn a call of `method` takes, by the names `args`
/// carries: the `accountId` of a `/set` call, and for `Email/copy` also its
/// `fromAccountId`. Only the accounts that `reaches` admits the caller to take a
/// turn: an account the caller does not reach takes none, so the refusal of the
/// call does not wait on it. Nothing for any other method.
pub(super) fn turned_accounts<'a>(
	method: &str,
	args: &'a Value,
	reaches: impl Fn(&str) -> bool,
) -> Vec<&'a str> {
	if method == "Email/copy" {
		let destination = named(args, "accountId").filter(|account| reaches(account));
		let source = named(args, "fromAccountId").filter(|source| reaches(source));
		destination.into_iter().chain(source).collect()
	} else if method.ends_with("/set") {
		named(args, "accountId")
			.filter(|account| reaches(account))
			.into_iter()
			.collect()
	} else {
		Vec::new()
	}
}

/// The text of the argument `key`, when it is a string.
fn named<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
	args.get(key).and_then(Value::as_str)
}

impl Drop for SetLock {
	fn drop(&mut self) {
		let mut taken = self
			.locks
			.taken
			.lock()
			.unwrap_or_else(PoisonError::into_inner);
		taken.remove(&self.account);
		self.locks.released.notify_all();
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde_json::json;
	use std::sync::mpsc;

	/// A wait long enough that no test here reaches its deadline by accident.
	const WAIT: Duration = Duration::from_secs(10);

	#[test]
	fn a_second_turn_of_an_account_waits_until_the_first_is_dropped() {
		let locks = Arc::new(SetLocks::default());
		let first = SetLock::take(&locks, "alice", WAIT).expect("the first turn is had");
		let (sent, received) = mpsc::channel();
		let waiter_locks = Arc::clone(&locks);
		let waiter = std::thread::spawn(move || {
			let _second = SetLock::take(&waiter_locks, "alice", WAIT)
				.expect("the second turn is had once the first is dropped");
			sent.send(()).expect("the test is listening");
		});

		// While the first turn is held the second one is not had, however long
		// the wait: nothing is sent.
		assert!(received.recv_timeout(Duration::from_millis(100)).is_err());
		drop(first);

		received
			.recv_timeout(Duration::from_secs(10))
			.expect("the second turn is had once the first is dropped");
		waiter.join().expect("the waiting thread ends");
	}

	#[test]
	fn turns_of_other_accounts_do_not_wait_for_each_other() {
		let locks = Arc::new(SetLocks::default());
		let _alice = SetLock::take(&locks, "alice", WAIT).expect("alice's turn is had");
		// Taken on this same thread: a turn that waited for alice's would hang
		// the test rather than fail it.
		let _bob = SetLock::take(&locks, "bob", WAIT).expect("bob's turn is had");
		assert_eq!(locks.taken.lock().expect("lock").len(), 2);
	}

	#[test]
	fn two_hundred_other_accounts_are_had_while_one_account_is_held() {
		let locks = Arc::new(SetLocks::default());
		let _alice = SetLock::take(&locks, "alice", WAIT).expect("alice's turn is had");
		let (sent, received) = mpsc::channel();
		let others = Arc::clone(&locks);
		std::thread::spawn(move || {
			let turns: Vec<SetLock> = (0..200)
				.map(|i| {
					SetLock::take(&others, &format!("account-{i}"), WAIT).expect("the turn is had")
				})
				.collect();
			sent.send(turns.len()).expect("the test is listening");
		});
		// Each of the 200 turns is had at once: none waits on alice's holder, and
		// a wait of its own would end after WAIT and fail the receive.
		let had = received
			.recv_timeout(WAIT)
			.expect("the other accounts' turns are had without waiting on alice");
		assert_eq!(had, 200);
	}

	#[test]
	fn a_turn_still_held_at_the_deadline_is_not_had() {
		let locks = Arc::new(SetLocks::default());
		let _first = SetLock::take(&locks, "alice", WAIT).expect("the first turn is had");
		let (sent, received) = mpsc::channel();
		let waiter_locks = Arc::clone(&locks);
		std::thread::spawn(move || {
			let second = SetLock::take(&waiter_locks, "alice", Duration::from_millis(50));
			sent.send(second.is_none()).expect("the test is listening");
		});
		// The wait ends at its deadline with the first turn still held: the second
		// call is refused, not parked until the first turn is dropped.
		assert!(
			received
				.recv_timeout(WAIT)
				.expect("the wait ends at its deadline")
		);
	}

	#[test]
	fn a_turn_is_an_entry_only_while_it_is_held() {
		let locks = Arc::new(SetLocks::default());
		let turn = SetLock::take(&locks, "alice", WAIT).expect("the turn is had");
		assert_eq!(locks.taken.lock().expect("lock").len(), 1);
		drop(turn);
		assert!(locks.taken.lock().expect("lock").is_empty());
	}

	#[test]
	fn take_all_takes_each_account_once_in_the_order_of_their_names() {
		let locks = Arc::new(SetLocks::default());
		let turns =
			SetLock::take_all(&locks, &["bob", "ann", "bob"], WAIT).expect("the turns are had");
		let names: Vec<&str> = turns.iter().map(|turn| turn.account.as_str()).collect();
		assert_eq!(names, ["ann", "bob"]);
	}

	#[test]
	fn take_all_holds_none_of_the_turns_when_one_is_still_held() {
		let locks = Arc::new(SetLocks::default());
		let _bob = SetLock::take(&locks, "bob", WAIT).expect("bob's turn is had");
		let refused = SetLock::take_all(&locks, &["ann", "bob"], Duration::from_millis(50));
		assert!(refused.is_none());
		// The turn of ann was given back with the others: it is had at once.
		let _ann = SetLock::take(&locks, "ann", WAIT).expect("ann's turn is free again");
	}

	#[test]
	fn take_all_shares_one_deadline_between_its_turns() {
		let locks = Arc::new(SetLocks::default());
		let _bob = SetLock::take(&locks, "bob", WAIT).expect("bob's turn is had");
		let ann = SetLock::take(&locks, "ann", WAIT).expect("ann's turn is had");
		// ann's turn is given back half-way through the wait, bob's never is. A
		// wait of its own for bob would end about 500 ms after the shared deadline.
		std::thread::spawn(move || {
			std::thread::sleep(Duration::from_millis(500));
			drop(ann);
		});
		let started = Instant::now();
		let refused = SetLock::take_all(&locks, &["bob", "ann"], Duration::from_millis(600));
		assert!(refused.is_none());
		assert!(
			started.elapsed() < Duration::from_millis(900),
			"the turns waited for more than one deadline"
		);
	}

	#[test]
	fn a_copy_takes_the_turns_of_both_accounts_the_caller_reaches() {
		let args = json!({ "accountId": "ann", "fromAccountId": "bob" });
		assert_eq!(
			turned_accounts("Email/copy", &args, |_| true),
			["ann", "bob"]
		);
	}

	#[test]
	fn a_copy_takes_no_turn_for_a_source_the_caller_does_not_reach() {
		let args = json!({ "accountId": "ann", "fromAccountId": "bob" });
		let turned = turned_accounts("Email/copy", &args, |name| name != "bob");
		assert_eq!(turned, ["ann"]);
	}

	#[test]
	fn a_copy_without_a_text_source_takes_only_its_destination() {
		let missing = json!({ "accountId": "ann" });
		let number = json!({ "accountId": "ann", "fromAccountId": 5 });
		let null = json!({ "accountId": "ann", "fromAccountId": null });
		for args in [missing, number, null] {
			assert_eq!(
				turned_accounts("Email/copy", &args, |_| true),
				["ann"],
				"{args}"
			);
		}
	}

	#[test]
	fn a_set_that_names_an_account_the_caller_does_not_reach_takes_no_turn() {
		let args = json!({ "accountId": "ann" });
		assert!(turned_accounts("Email/set", &args, |name| name != "ann").is_empty());
		assert_eq!(turned_accounts("Email/set", &args, |_| true), ["ann"]);
	}

	#[test]
	fn a_set_takes_the_turn_of_its_account_and_other_methods_take_none() {
		let args = json!({ "accountId": "ann", "fromAccountId": "bob" });
		assert_eq!(turned_accounts("Email/set", &args, |_| true), ["ann"]);
		assert!(turned_accounts("Email/get", &args, |_| true).is_empty());
	}
}
