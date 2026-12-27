//! Holding the admission lock of an account against a writer, for the tests
//! that the runtime worker is handed over while the writer waits for it.

use std::path::Path;
use std::sync::{Arc, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long the holder gives up after. A test that passes does not wait it.
const PATIENCE: Duration = Duration::from_secs(30);

pub(crate) struct Admission(JoinHandle<bool>);

/// Hold the admission lock of `account` on a thread of its own. Once a writer
/// has taken the handle of the lock, to lock it, the holder spawns a task on
/// the current runtime and releases the lock when that task has run. On a
/// runtime of one worker the task runs only if the writer hands it over.
pub(crate) fn hold_admission(data_dir: &Path, account: &str) -> Admission {
	let runtime = tokio::runtime::Handle::current();
	let lock = crate::smtp::quota::delivery_lock_for(data_dir, account);
	let (held, is_held) = mpsc::channel();
	let holder = std::thread::spawn(move || {
		let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
		held.send(()).expect("held");
		let start = Instant::now();
		while Arc::strong_count(&lock) < 2 {
			if start.elapsed() > PATIENCE {
				return false;
			}
			std::thread::sleep(Duration::from_millis(1));
		}
		let (ran, has_run) = mpsc::channel();
		runtime.spawn(async move {
			let _ = ran.send(());
		});
		let ran = has_run.recv_timeout(PATIENCE).is_ok();
		drop(guard);
		ran
	});
	is_held.recv().expect("the lock is held");
	Admission(holder)
}

impl Admission {
	/// Whether another task ran while the writer waited.
	pub(crate) fn a_task_ran(self) -> bool {
		self.0.join().expect("holder")
	}
}
