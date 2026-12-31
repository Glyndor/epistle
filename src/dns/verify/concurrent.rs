//! Run borrowing futures together, a few at a time.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

/// A boxed future that may borrow from its caller.
pub(super) type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The results of `futures`, in their order, with at most `limit` of them
/// running at once.
pub(super) async fn bounded<T>(futures: Vec<Pending<'_, T>>, limit: usize) -> Vec<T> {
	let mut results: Vec<Option<T>> = futures.iter().map(|_| None).collect();
	let mut waiting: VecDeque<(usize, Pending<'_, T>)> = futures.into_iter().enumerate().collect();
	let mut running: Vec<(usize, Pending<'_, T>)> = Vec::new();
	poll_fn(|cx| {
		loop {
			while running.len() < limit.max(1) {
				match waiting.pop_front() {
					Some(next) => running.push(next),
					None => break,
				}
			}
			let before = running.len();
			running.retain_mut(|(at, future)| match future.as_mut().poll(cx) {
				Poll::Ready(value) => {
					results[*at] = Some(value);
					false
				}
				Poll::Pending => true,
			});
			if running.is_empty() && waiting.is_empty() {
				return Poll::Ready(());
			}
			// A place came free and something waits for it: poll again so
			// the newcomer registers its waker.
			if running.len() == before || waiting.is_empty() {
				return Poll::Pending;
			}
		}
	})
	.await;
	results.into_iter().flatten().collect()
}
