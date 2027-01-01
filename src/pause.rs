//! Named pause points for the tests of concurrent requests. Production code
//! calls [`at`] where another request may run in between two steps; outside
//! tests the call compiles to nothing. A test calls [`hold`] for one point and
//! one key (an account name or a temporary folder), so parallel tests do not
//! catch each other's pauses. The paused code waits until the [`Hold`] is
//! dropped, or for at most [`WAIT`].

#[cfg(test)]
use std::sync::{
	Mutex,
	atomic::{AtomicU64, Ordering},
	mpsc,
};
#[cfg(test)]
use std::time::Duration;

/// The longest a paused step waits for its test to release it.
#[cfg(test)]
pub(crate) const WAIT: Duration = Duration::from_secs(10);

#[cfg(test)]
struct Pause {
	id: u64,
	point: &'static str,
	key: String,
	reached: Option<mpsc::Sender<()>>,
	resume: mpsc::Receiver<()>,
}

#[cfg(test)]
static PAUSES: Mutex<Vec<Pause>> = Mutex::new(Vec::new());

#[cfg(test)]
static NEXT: AtomicU64 = AtomicU64::new(1);

/// A pause point of production code: if a test holds `point` for `key`, the
/// call tells the test it was reached and waits until the test releases it.
#[cfg(test)]
pub(crate) fn at(point: &'static str, key: &str) {
	let taken = {
		let mut pauses = PAUSES
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		pauses
			.iter()
			.position(|pause| pause.point == point && pause.key == key)
			.map(|index| pauses.remove(index))
	};
	let Some(mut pause) = taken else {
		return;
	};
	if let Some(reached) = pause.reached.take() {
		let _ = reached.send(());
	}
	// Returns at once when the hold is dropped (the sender is gone). On a
	// multi-thread runtime the worker is handed over while it waits, so the
	// mock or any other task on that runtime can still answer; on a
	// current-thread runtime or off a runtime `may_block` just waits.
	let _ = crate::util::blocking::may_block(|| pause.resume.recv_timeout(WAIT));
}

/// A pause point of production code: nothing outside tests.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn at(_point: &'static str, _key: &str) {}

/// The test's side of one pause: [`Hold::reached`] says the code stopped
/// there, and dropping the hold lets it go on.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Hold {
	id: u64,
	resume: Option<mpsc::Sender<()>>,
	reached: Option<mpsc::Receiver<()>>,
}

/// Pause the next call of [`at`] for `point` and `key`.
#[cfg(test)]
///
/// Panics when another hold of the same point and key is still waiting: two
/// tests would take each other's pause, so each test needs its own key.
pub(crate) fn hold(point: &'static str, key: &str) -> Hold {
	let (reached_tx, reached_rx) = mpsc::channel();
	let (resume_tx, resume_rx) = mpsc::channel();
	let id = NEXT.fetch_add(1, Ordering::Relaxed);
	let mut pauses = PAUSES
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner());
	assert!(
		!pauses
			.iter()
			.any(|pause| pause.point == point && pause.key == key),
		"pause point {point}/{key} is held by another test"
	);
	pauses.push(Pause {
		id,
		point,
		key: key.to_owned(),
		reached: Some(reached_tx),
		resume: resume_rx,
	});
	drop(pauses);
	Hold {
		id,
		resume: Some(resume_tx),
		reached: Some(reached_rx),
	}
}

#[cfg(test)]
impl Hold {
	/// Wait until the paused code has reached the point. False when it did
	/// not within [`WAIT`]. The wait is measured in real time on a blocking
	/// thread: a paused runtime clock would jump over it while the paused
	/// code still works.
	pub(crate) async fn reached(&mut self) -> bool {
		let Some(reached) = self.reached.take() else {
			return true;
		};
		tokio::task::spawn_blocking(move || reached.recv_timeout(WAIT).is_ok())
			.await
			.unwrap_or(false)
	}
}

#[cfg(test)]
impl Drop for Hold {
	fn drop(&mut self) {
		PAUSES
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner())
			.retain(|pause| pause.id != self.id);
		drop(self.resume.take());
	}
}

#[cfg(test)]
mod tests {
	use super::{at, hold};

	#[test]
	fn a_second_hold_of_a_held_point_and_key_panics() {
		let _first = hold("pause_test_duplicate", "key");
		let second = std::panic::catch_unwind(|| hold("pause_test_duplicate", "key"));
		let payload = second.expect_err("the second hold must panic");
		let message = payload.downcast_ref::<String>().expect("the panic message");
		assert!(
			message.contains("pause point pause_test_duplicate/key is held by another test"),
			"{message}"
		);
	}

	#[tokio::test(start_paused = true)]
	async fn reached_answers_in_real_time_under_a_paused_clock() {
		let mut paused = hold("pause_test_reached", "key");
		let code = std::thread::spawn(|| at("pause_test_reached", "key"));
		assert!(
			paused.reached().await,
			"the paused code never reached the point"
		);
		drop(paused);
		code.join().expect("the paused code");
	}
}
