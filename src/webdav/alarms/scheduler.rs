//! The loop that sends the alarm emails: every minute, for each account the
//! setting admits, the alarms that are due are sent to its owner.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::task::JoinHandle;

use super::bounds::{MAX_MOVED, Queue, first_out_of_work, first_over_cap, first_unwritable};
use super::held::{Holder, forget_removed, holder_of, keep_unwritten, unwritten, written};
use super::reading;
use super::record::{Unread, load, save, state_path};
use super::window::MAX_LEAD;
use super::{DAY, Due, Event, LATE, Moved, State, due, moved_into, parse, reminder};
use crate::directory_store::AccountId;
use crate::shutdown::Drain;
use crate::smtp::session::AcceptedMessage;
use crate::storage::lock::FileLock;
use crate::util::path_component::AccountName;
use crate::webdav::rrule;

/// How often the alarms are looked for.
const EVERY: Duration = Duration::from_secs(60);
/// How long a shutdown waits for a scan that is already running to notice it
/// must stop.
const STOP_WAIT: Duration = Duration::from_secs(2);
/// The steps the recurrences of one account may take in a scan, over all its
/// events, so that one account cannot hold the scan of the others.
const SCAN_WORK: usize = 20 * rrule::DEFAULT_BUDGET;

/// Whether the alarms of an account are sent.
pub type Enabled = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// The identifier the directory holds for an account.
pub type Listed = Arc<dyn Fn(&str) -> Option<AccountId> + Send + Sync>;
/// The address the alarms of an account are sent to.
pub type Owner = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
/// Hands one message to delivery; an `Err` leaves the alarm to the next scan.
pub type Deliver = Arc<dyn Fn(AcceptedMessage) -> Result<(), String> + Send + Sync>;

/// Sets the flag of a scan when dropped, so that the blocking scan ends however
/// the task that started it ends.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
	fn drop(&mut self) {
		self.0.store(true, Ordering::Relaxed);
	}
}

/// Start the loop. It ends once `drain` starts.
pub fn spawn(
	data_dir: PathBuf,
	drain: Arc<Drain>,
	enabled: Enabled,
	listed: Listed,
	owner: Owner,
	deliver: Deliver,
) -> JoinHandle<()> {
	tokio::spawn(run(data_dir, drain, enabled, listed, owner, deliver))
}

async fn run(
	data_dir: PathBuf,
	drain: Arc<Drain>,
	enabled: Enabled,
	listed: Listed,
	owner: Owner,
	deliver: Deliver,
) {
	let mut ticks = tokio::time::interval(EVERY);
	loop {
		tokio::select! {
			() = drain.started() => return,
			_ = ticks.tick() => {}
		}
		let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
		let (dir, on, ids, who, send, flag) = (
			data_dir.clone(),
			enabled.clone(),
			listed.clone(),
			owner.clone(),
			deliver.clone(),
			stop.0.clone(),
		);
		let mut scan = tokio::task::spawn_blocking(move || {
			scan_all_until(&dir, now_secs(), &*on, &*ids, &*who, &*send, &flag);
		});
		tokio::select! {
			_ = &mut scan => {}
			() = drain.started() => {
				stop.0.store(true, Ordering::Relaxed);
				let _ = tokio::time::timeout(STOP_WAIT, &mut scan).await;
				return;
			}
		}
	}
}

fn now_secs() -> i64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |since| since.as_secs() as i64)
}

/// One look at every account of `data_dir` the setting admits. Once `stop` is
/// set it reads no further object and delivers nothing more.
pub fn scan_all_until(
	data_dir: &Path,
	now: i64,
	enabled: &dyn Fn(&str) -> bool,
	listed: &dyn Fn(&str) -> Option<AccountId>,
	owner: &dyn Fn(&str) -> Option<String>,
	deliver: &dyn Fn(AcceptedMessage) -> Result<(), String>,
	stop: &AtomicBool,
) {
	// Two scans of one data directory never overlap, so no alarm is sent twice
	// by two of them: the loop waits for a scan before the next, and this lock
	// keeps out a second server on the same directory.
	let _scanning = match FileLock::try_acquire(&data_dir.join(".alarms.lock")) {
		Ok(Some(lock)) => lock,
		Ok(None) => return,
		Err(error) => {
			tracing::warn!(%error, "the alarm lock cannot be taken: no alarm is sent");
			return;
		}
	};
	let Ok(entries) = std::fs::read_dir(data_dir.join("accounts")) else {
		return;
	};
	forget_removed(data_dir);
	for entry in entries.flatten() {
		if stop.load(Ordering::Relaxed) {
			return;
		}
		let Some(account) = entry.file_name().to_str().map(str::to_string) else {
			continue;
		};
		if !enabled(&account) {
			continue;
		}
		// Fixed before the address and the calendars are read.
		let holder = holder_of(data_dir, &account, listed(&account));
		let Some(address) = owner(&account) else {
			continue;
		};
		let Some(root) = AccountName::new(&account)
			.ok()
			.and_then(|name| name.root(data_dir).ok())
		else {
			continue;
		};
		let scan = Scan {
			data_dir,
			account: &account,
			holder,
			address,
			listed,
			owner,
		};
		scan.run(&root, now, deliver, stop);
	}
}

/// The account one scan reads: the holder of the name when the scan began.
struct Scan<'a> {
	data_dir: &'a Path,
	account: &'a str,
	holder: Holder,
	/// The address of the account when the scan began.
	address: String,
	listed: &'a dyn Fn(&str) -> Option<AccountId>,
	owner: &'a dyn Fn(&str) -> Option<String>,
}

impl Scan<'_> {
	/// Whether the name still belongs to that holder.
	fn holds(&self) -> bool {
		let listed = (self.listed)(self.account);
		holder_of(self.data_dir, self.account, listed) == self.holder
	}

	/// Write `state` to `path`, and tell whether the scan may go on: not once
	/// the name has another holder, nor when the write fails. A record that
	/// cannot be written is kept in the process, and nothing more is sent
	/// until a write works. A reminder is sent at least once: it can go out
	/// twice when the name gets another holder while its delivery is under
	/// way, or after a crash between the delivery and this write, if the next
	/// start finds it less than an hour late. The check of the holder here is
	/// only an early exit that nothing depends on: the name can change hands
	/// before the write, and the record says whom it was written for.
	fn keep(&self, path: &Path, state: &mut State) -> bool {
		if !self.holds() {
			return false;
		}
		state.holder = self.holder.text();
		match save(path, state) {
			Ok(()) => {
				written(self.data_dir, self.account);
				true
			}
			Err(error) => {
				let account = self.account;
				tracing::warn!(%account, %error, "the alarm state cannot be written");
				keep_unwritten(self.data_dir, account, self.holder, state.clone());
				false
			}
		}
	}

	/// Send the alarms of the account whose root is `root`, across all its
	/// calendar collections. The state is written after each send. A state
	/// that does not parse is replaced by one that sends no alarm due before
	/// this scan; one that cannot be read sends nothing and is left as it is.
	/// Stops before an object, an event or a delivery once `stop` is set, and
	/// before a delivery once the name has another holder.
	fn run(
		&self,
		root: &Path,
		now: i64,
		deliver: &dyn Fn(AcceptedMessage) -> Result<(), String>,
		stop: &AtomicBool,
	) {
		let account = self.account;
		let path = state_path(root);
		let kept = unwritten(self.data_dir, account, self.holder);
		let unsaved = kept.is_some();
		let read = || {
			load(&path).map(|state| {
				if self.holder.wrote(&state.holder, self.data_dir, account) {
					state
				} else {
					State::default()
				}
			})
		};
		let mut replaced = false;
		let mut state = match kept.map_or_else(read, Ok) {
			Ok(state) => state,
			Err(Unread::Damaged(error)) => {
				tracing::warn!(
					%account,
					%error,
					"a new alarm record is started: the alarms already due are not sent"
				);
				replaced = true;
				State::replacement(now)
			}
			Err(Unread::Failed(error)) => {
				tracing::warn!(%account, %error, "the alarm state does not read: no alarm is sent");
				return;
			}
		};
		let pruned = state.prune(now);
		let _warnings = crate::util::fs_walk::warning_scope();
		let calendars: Vec<_> = reading::calendars(root)
			.into_iter()
			.map(|(calendar, objects)| {
				let floating = crate::webdav::tz::floating(
					&calendar,
					root,
					now - LATE - MAX_LEAD,
					now + MAX_LEAD,
				);
				(floating, objects)
			})
			.collect();
		// The objects are read one at a time, twice: the overrides of every object
		// are known before any event is judged, because one in an object moves an
		// occurrence of a series in another. An object is judged with its own
		// overrides as just read, too. One written to another object between the
		// two readings may be seen only by the next scan, a minute later.
		// `false` once `stop` is set, which leaves the rest unread.
		let each = |visit: &mut dyn FnMut(&[Vec<Event>])| {
			for (floating, objects) in &calendars {
				for path in objects {
					if stop.load(Ordering::Relaxed) {
						return false;
					}
					let today = now.div_euclid(DAY);
					if let Some(ics) = reading::object(root, account, path, today) {
						visit(&parse(std::slice::from_ref(&ics), floating, now));
					}
				}
			}
			true
		};
		let mut moved = Moved::new();
		let mut room = MAX_MOVED;
		if !each(&mut |parsed| moved_into(parsed, &mut moved, &mut room)) {
			return;
		}
		crate::pause::at("alarms_objects_read", account);
		let mut queue = Queue::default();
		let mut work = SCAN_WORK;
		if !each(&mut |parsed| {
			moved_into(parsed, &mut moved, &mut room);
			due(parsed, &state, now, &moved, &mut work, stop, &mut queue);
		}) || stop.load(Ordering::Relaxed)
		{
			return;
		}
		if (work == 0 || room == 0) && first_out_of_work(account, now.div_euclid(DAY)) {
			tracing::warn!(
				%account,
				"the recurrences of an account are over the limits of a scan: some are not followed"
			);
		}
		if (unsaved || replaced || pruned) && !self.keep(&path, &mut state) {
			return;
		}
		let day = (now / 86_400).max(0) as u64;
		for Due {
			key,
			summary,
			until,
		} in queue.send.into_values()
		{
			if stop.load(Ordering::Relaxed) || !self.holds() {
				break;
			}
			if !state.room_in_day(day) {
				if first_over_cap(account, day as i64) {
					tracing::warn!(%account, "alarm emails over the daily cap are not sent");
				}
				break;
			}
			// Asked again for each delivery: a title must not reach whoever
			// holds the address since.
			if (self.owner)(account).as_deref() != Some(self.address.as_str()) {
				if first_unwritable(account, &key) {
					tracing::warn!(%account, "the address for alarms changed: the alarm is not sent");
				}
				continue;
			}
			let Some(message) = reminder(&self.address, &summary) else {
				if first_unwritable(account, &key) {
					tracing::warn!(%account, "an alarm email cannot be written and is not sent");
				}
				continue;
			};
			match deliver(message) {
				Ok(()) => {
					state.charge_day(day);
					state.record(key, now, until);
					if !self.keep(&path, &mut state) {
						return;
					}
				}
				Err(error) => tracing::warn!(%account, %error, "an alarm email was refused"),
			}
		}
	}
}

/// The alarms of the account whose root is `root`, under its holder of now.
#[cfg(test)]
pub fn scan_account_until(
	root: &Path,
	account: &str,
	now: i64,
	owner: &dyn Fn(&str) -> Option<String>,
	deliver: &dyn Fn(AcceptedMessage) -> Result<(), String>,
	stop: &AtomicBool,
) {
	let Some(data_dir) = root.parent().and_then(Path::parent) else {
		return;
	};
	let Some(address) = owner(account) else {
		return;
	};
	let scan = Scan {
		data_dir,
		account,
		holder: holder_of(data_dir, account, None),
		address,
		listed: &|_| None,
		owner,
	};
	scan.run(root, now, deliver, stop);
}

/// One look at every account of `data_dir`, never stopped.
#[cfg(test)]
pub fn scan_all(
	data_dir: &Path,
	now: i64,
	enabled: &dyn Fn(&str) -> bool,
	owner: &dyn Fn(&str) -> Option<String>,
	deliver: &dyn Fn(AcceptedMessage) -> Result<(), String>,
) {
	scan_all_until(
		data_dir,
		now,
		enabled,
		&|_| None,
		owner,
		deliver,
		&AtomicBool::new(false),
	);
}

/// The alarms of one account, never stopped.
#[cfg(test)]
pub fn scan_account(
	root: &Path,
	account: &str,
	now: i64,
	owner: &str,
	deliver: &dyn Fn(AcceptedMessage) -> Result<(), String>,
) {
	scan_account_until(
		root,
		account,
		now,
		&|_| Some(owner.to_string()),
		deliver,
		&AtomicBool::new(false),
	);
}
