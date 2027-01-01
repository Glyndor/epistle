use std::cell::{Cell, RefCell};

use super::*;

/// An identity that records what was asked of it.
struct Recorded {
	now: Cell<u32>,
	asked: RefCell<Vec<u32>>,
	/// Whether root can still be had, as before the drop.
	root: bool,
	group: Cell<u32>,
	groups: RefCell<Vec<u32>>,
	refuses_groups: bool,
	keeps_group: bool,
	/// Every change, in the order it was made.
	steps: RefCell<Vec<String>>,
}

impl Recorded {
	fn service() -> Self {
		Recorded {
			now: Cell::new(65534),
			asked: RefCell::default(),
			root: true,
			group: Cell::new(65534),
			groups: RefCell::default(),
			refuses_groups: false,
			keeps_group: false,
			steps: RefCell::default(),
		}
	}

	/// A thread of a root process, with groups of its own.
	fn root() -> Self {
		let identity = Self::service();
		identity.now.set(0);
		identity.group.set(0);
		identity.groups.replace(vec![0, 4]);
		identity
	}

	fn step(&self, step: impl Into<String>) {
		self.steps.borrow_mut().push(step.into());
	}
}

impl Identity for Recorded {
	fn ask(&self, uid: u32) {
		self.asked.borrow_mut().push(uid);
		self.step(format!("user {uid}"));
		if uid != 0 || self.root {
			self.now.set(uid);
		}
	}

	fn current(&self) -> u32 {
		self.now.get()
	}

	fn ask_group(&self, gid: u32) {
		self.step(format!("group {gid}"));
		if !self.keeps_group {
			self.group.set(gid);
		}
	}

	fn current_group(&self) -> u32 {
		self.group.get()
	}

	fn groups(&self) -> io::Result<Vec<u32>> {
		Ok(self.groups.borrow().clone())
	}

	fn set_groups(&self, groups: &[u32]) -> io::Result<()> {
		self.step(format!("groups {groups:?}"));
		if self.refuses_groups {
			return Err(denied());
		}
		self.groups.replace(groups.to_vec());
		Ok(())
	}
}

fn service() -> Service {
	Service::new(65534, Path::new("/var/lib/mail"))
}

fn denied() -> io::Error {
	io::ErrorKind::PermissionDenied.into()
}

/// Refused to the service user, given to root.
fn roots<'a>(identity: &'a Recorded) -> impl Fn() -> io::Result<&'static str> + 'a {
	move || match identity.current() {
		0 => Ok("secret"),
		_ => Err(denied()),
	}
}

fn outside(_: &&str) -> io::Result<PathBuf> {
	Ok(PathBuf::from("/etc/mail/tls.key"))
}

#[test]
fn a_process_that_did_not_enter_takes_no_identity() {
	let identity = Recorded::service();
	let error = guarded(
		&identity,
		None,
		Path::new("/etc/mail/tls.key"),
		roots(&identity),
		outside,
	)
	.expect_err("the plain call");
	assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
	assert!(identity.asked.borrow().is_empty());
	// Nothing in the test process entered, and no start without root does.
	assert!(!entered());
}

#[test]
fn what_the_service_user_reads_takes_no_identity() {
	let identity = Recorded::service();
	let found = guarded(
		&identity,
		Some(&service()),
		Path::new("/etc/mail/tls.pem"),
		|| Ok("public"),
		outside,
	);
	assert_eq!(found.expect("read"), "public");
	assert!(identity.asked.borrow().is_empty());
}

#[test]
fn a_refused_file_outside_is_read_as_root_and_the_identity_given_back() {
	let identity = Recorded::service();
	let found = guarded(
		&identity,
		Some(&service()),
		Path::new("/etc/mail/tls.key"),
		roots(&identity),
		outside,
	);
	assert_eq!(found.expect("read"), "secret");
	assert_eq!(*identity.asked.borrow(), [0, 65534]);
}

#[test]
fn a_path_under_the_data_directory_is_never_read_as_root() {
	for path in ["/var/lib/mail/keys/tls.key", "/var/lib/mail/./domains.toml"] {
		let identity = Recorded::service();
		let error = guarded(
			&identity,
			Some(&service()),
			Path::new(path),
			roots(&identity),
			outside,
		)
		.expect_err("refused");
		assert!(error.to_string().contains("chown 65534"), "{error}");
		assert!(identity.asked.borrow().is_empty(), "{path}");
	}
}

#[test]
fn what_leads_into_the_data_directory_is_not_used() {
	let identity = Recorded::service();
	guarded(
		&identity,
		Some(&service()),
		Path::new("/etc/mail/tls.key"),
		roots(&identity),
		|_| Ok(PathBuf::from("/var/lib/mail/planted")),
	)
	.expect_err("the descriptor is of a file under the data directory");
	assert_eq!(*identity.asked.borrow(), [0, 65534]);
}

#[test]
fn the_identity_is_given_back_on_an_error_and_on_a_panic() {
	let identity = Recorded::service();
	guarded(
		&identity,
		Some(&service()),
		Path::new("/etc/mail/absent"),
		|| -> io::Result<&str> {
			Err(match identity.current() {
				0 => io::ErrorKind::NotFound.into(),
				_ => denied(),
			})
		},
		outside,
	)
	.expect_err("not there");
	assert_eq!(identity.current(), 65534);

	let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		let _root = AsRoot::take(&identity, 65534).expect("root");
		panic!("while root");
	}));
	assert!(panicked.is_err());
	assert_eq!(identity.current(), 65534);
}

#[test]
fn an_identity_that_cannot_be_given_back_ends_the_process() {
	/// Stays root whatever is asked.
	struct Stuck;
	impl Identity for Stuck {
		fn ask(&self, _: u32) {}
		fn current(&self) -> u32 {
			0
		}
		fn ask_group(&self, _: u32) {}
		fn current_group(&self) -> u32 {
			0
		}
		fn groups(&self) -> std::io::Result<Vec<u32>> {
			Ok(Vec::new())
		}
		fn set_groups(&self, _: &[u32]) -> std::io::Result<()> {
			Ok(())
		}
	}
	thread_local! {
		static LOST: Cell<bool> = const { Cell::new(false) };
	}
	let mut root = AsRoot::take(&Stuck, 65534).expect("root");
	// The process would abort here; the test notes it instead.
	root.lost = || LOST.set(true);
	drop(root);
	assert!(LOST.get());
}

#[test]
fn a_process_that_cannot_be_root_any_more_takes_nothing() {
	let identity = Recorded {
		root: false,
		..Recorded::service()
	};
	assert!(AsRoot::take(&identity, 65534).is_none());
	assert_eq!(identity.current(), 65534);
}

const AS_OWNER_AND_BACK: [&str; 7] = [
	"groups [990]",
	"group 990",
	"user 991",
	"work",
	"user 0",
	"group 0",
	"groups [0, 4]",
];

#[test]
fn work_as_an_owner_takes_its_group_then_its_user_and_gives_both_back() {
	let identity = Recorded::root();

	let done = as_owner(
		&identity,
		991,
		990,
		|| panic!("lost"),
		|| {
			identity.step("work");
			7
		},
	);

	assert_eq!(done.expect("work"), 7);
	assert_eq!(*identity.steps.borrow(), AS_OWNER_AND_BACK);
}

#[test]
fn a_panic_of_the_work_still_gives_the_identity_back() {
	let identity = Recorded::root();

	let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
		as_owner(
			&identity,
			991,
			990,
			|| {},
			|| {
				identity.step("work");
				panic!("the work fails");
			},
		)
	}));

	assert!(done.is_err());
	assert_eq!(*identity.steps.borrow(), AS_OWNER_AND_BACK);
}

#[test]
fn without_root_or_for_a_root_owner_the_work_takes_no_identity() {
	for (identity, owner) in [(Recorded::service(), 991), (Recorded::root(), 0)] {
		let done = as_owner(&identity, owner, owner, || panic!("lost"), || 7);

		assert_eq!(done.expect("work"), 7);
		assert!(identity.steps.borrow().is_empty());
	}
}

#[test]
fn refused_groups_change_nothing_and_run_no_work() {
	let identity = Recorded {
		refuses_groups: true,
		..Recorded::root()
	};

	let done = as_owner(&identity, 991, 990, || panic!("lost"), || panic!("work"));

	done.expect_err("refused");
	assert_eq!(*identity.steps.borrow(), ["groups [990]"]);
	assert_eq!((identity.current(), identity.current_group()), (0, 0));
	assert_eq!(*identity.groups.borrow(), [0, 4]);
}

#[test]
fn a_group_that_does_not_change_runs_no_work_and_gives_everything_back() {
	let identity = Recorded {
		keeps_group: true,
		..Recorded::root()
	};

	let done = as_owner(&identity, 991, 990, || panic!("lost"), || panic!("work"));

	done.expect_err("unchanged");
	assert_eq!(
		*identity.steps.borrow(),
		[
			"groups [990]",
			"group 990",
			"user 0",
			"group 0",
			"groups [0, 4]"
		]
	);
	assert_eq!((identity.current(), identity.current_group()), (0, 0));
	assert_eq!(*identity.groups.borrow(), [0, 4]);
}
