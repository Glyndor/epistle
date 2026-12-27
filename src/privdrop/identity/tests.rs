use std::cell::{Cell, RefCell};

use super::*;

/// An identity that records what was asked of it.
struct Recorded {
	now: Cell<u32>,
	asked: RefCell<Vec<u32>>,
	/// Whether root can still be had, as before the drop.
	root: bool,
}

impl Recorded {
	fn service() -> Self {
		Recorded {
			now: Cell::new(65534),
			asked: RefCell::default(),
			root: true,
		}
	}
}

impl Identity for Recorded {
	fn ask(&self, uid: u32) {
		self.asked.borrow_mut().push(uid);
		if uid != 0 || self.root {
			self.now.set(uid);
		}
	}

	fn current(&self) -> u32 {
		self.now.get()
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
