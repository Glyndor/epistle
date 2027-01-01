//! The wait for an account's admission lock, which has a deadline: its holders
//! may copy a whole folder or remove an account under it.

use std::io;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use crate::util::blocking::may_block;

/// The pause between two attempts.
const POLL: Duration = Duration::from_millis(10);

/// Take the admission lock `lock`, waiting at most `wait`. A lock still taken
/// then is a `TimedOut` error: the caller writes nothing and answers "try
/// later".
pub(crate) fn hold_admission_within<T>(
	lock: &Mutex<T>,
	wait: Duration,
) -> io::Result<MutexGuard<'_, T>> {
	let deadline = Instant::now() + wait;
	#[cfg(test)]
	let mut noted = false;
	loop {
		match lock.try_lock() {
			Ok(held) => return Ok(held),
			Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
			Err(TryLockError::WouldBlock) => {}
		}
		#[cfg(test)]
		if !std::mem::replace(&mut noted, true) {
			crate::storage::lock::reached::note(&watch_key(lock));
		}
		if Instant::now() >= deadline {
			return Err(io::Error::new(
				io::ErrorKind::TimedOut,
				"the lock is busy: it is still taken",
			));
		}
		may_block(|| std::thread::sleep(POLL));
	}
}

/// What a test watches to learn that a writer waits for `lock`.
#[cfg(test)]
pub(crate) fn watch_key<T>(lock: &Mutex<T>) -> std::path::PathBuf {
	std::path::PathBuf::from(format!("admission:{lock:p}"))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_lock_that_stays_taken_is_an_error_and_not_an_endless_wait() {
		let lock = Mutex::new(());
		let held = lock.lock().expect("lock");
		let refused = hold_admission_within(&lock, Duration::from_millis(30));
		assert_eq!(
			refused.map(drop).map_err(|e| e.kind()),
			Err(io::ErrorKind::TimedOut)
		);
		drop(held);
		assert!(hold_admission_within(&lock, Duration::ZERO).is_ok());
	}
}
