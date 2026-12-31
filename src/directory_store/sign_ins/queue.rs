//! The bounded queue of a record written away from the sign-in, with the
//! thread that drains it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

/// A queue whose writer thread starts with the first item, and again with the
/// next one when it has ended.
#[derive(Debug)]
pub(crate) struct Queue<T> {
	writer: Mutex<Option<(SyncSender<T>, JoinHandle<()>)>>,
	/// Whether the last start of a thread failed, and was logged.
	unstarted: AtomicBool,
	#[cfg(test)]
	/// Held by a flush from the take of the writer until it has ended, so
	/// that a flush that finds no writer waits for the one that took it.
	flushes: Mutex<()>,
}

impl<T> Default for Queue<T> {
	fn default() -> Self {
		Queue {
			writer: Mutex::new(None),
			unstarted: AtomicBool::new(false),
			#[cfg(test)]
			flushes: Mutex::new(()),
		}
	}
}

impl<T: Send + 'static> Queue<T> {
	/// Hand `item` to the writer, a thread called `name` that runs `drain`
	/// over `data_dir`. Never waits: `false` when there is no room or no
	/// thread.
	pub(crate) fn push(
		&self,
		item: T,
		name: &str,
		capacity: usize,
		data_dir: &Path,
		drain: fn(PathBuf, Receiver<T>),
	) -> bool {
		let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
		let item = match writer.as_ref() {
			Some((sender, _)) => match sender.try_send(item) {
				Ok(()) => return true,
				Err(TrySendError::Full(_)) => return false,
				// The thread ended: another is started.
				Err(TrySendError::Disconnected(item)) => item,
			},
			None => item,
		};
		*writer = None;
		let (sender, receiver) = sync_channel::<T>(capacity);
		let data_dir = data_dir.to_path_buf();
		let spawned = std::thread::Builder::new()
			.name(name.to_string())
			.spawn(move || drain(data_dir, receiver));
		match spawned {
			Ok(worker) => {
				self.unstarted.store(false, Ordering::Relaxed);
				*writer = Some((sender, worker));
			}
			Err(error) => {
				if !self.unstarted.swap(true, Ordering::Relaxed) {
					tracing::warn!(%error, thread = name, "cannot start a thread that records sign-ins");
				}
			}
		}
		writer
			.as_ref()
			.is_some_and(|(sender, _)| sender.try_send(item).is_ok())
	}

	/// Wait until everything handed to the writer is written.
	#[cfg(test)]
	pub(crate) fn flush(&self) {
		let _turn = self.flushes.lock().unwrap_or_else(PoisonError::into_inner);
		let writer = self
			.writer
			.lock()
			.unwrap_or_else(PoisonError::into_inner)
			.take();
		if let Some((sender, worker)) = writer {
			drop(sender);
			if worker.join().is_err() {
				tracing::warn!("a thread that records sign-ins ended with a panic");
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::sync::mpsc::{Sender, channel};
	use std::time::Duration;

	static PAUSE: Mutex<()> = Mutex::new(());

	/// Takes nothing while `PAUSE` is held, then answers for each item.
	fn drain(_: PathBuf, receiver: Receiver<Sender<()>>) {
		drop(PAUSE.lock().unwrap_or_else(PoisonError::into_inner));
		for taken in receiver {
			let _ = taken.send(());
		}
	}

	#[test]
	fn a_full_queue_refuses_at_once_and_takes_items_again_once_drained() {
		let queue = Queue::default();
		let (taken, takes) = channel();
		let push = || queue.push(taken.clone(), "queue-test", 256, Path::new("."), drain);
		let paused = PAUSE.lock().unwrap_or_else(PoisonError::into_inner);
		for _ in 0..256 {
			assert!(push());
		}
		assert!(!push());
		drop(paused);
		for _ in 0..256 {
			takes.recv_timeout(Duration::from_secs(30)).expect("taken");
		}
		assert!(push());
		takes.recv_timeout(Duration::from_secs(30)).expect("taken");
		queue.flush();
	}

	#[test]
	fn pushes_from_many_threads_are_all_taken() {
		let queue = Queue::default();
		let (taken, takes) = channel();
		let accepted: usize = std::thread::scope(|scope| {
			let pushers: Vec<_> = (0..8)
				.map(|_| {
					let (queue, taken) = (&queue, taken.clone());
					scope.spawn(move || {
						(0..50)
							.filter(|_| {
								let item = taken.clone();
								queue.push(item, "queue-test", 1024, Path::new("."), drain)
							})
							.count()
					})
				})
				.collect();
			pushers.into_iter().map(|p| p.join().expect("push")).sum()
		});
		queue.flush();
		assert_eq!(accepted, 400);
		assert_eq!(takes.try_iter().count(), accepted);
	}

	/// Ends with a panic on its first item.
	fn panicking(_: PathBuf, receiver: Receiver<Sender<()>>) {
		let _item = receiver.recv();
		panic!("a writer that fails");
	}

	#[test]
	fn a_flush_returns_when_the_writer_panicked() {
		let queue = Queue::default();
		let (taken, takes) = channel();
		assert!(queue.push(taken, "queue-test", 1, Path::new("."), panicking));
		queue.flush();
		assert!(takes.try_recv().is_err());
	}
}
