//! Why a lookup failed, for a report that has to say it.
//!
//! [`super::DnsFailure`] only says that a lookup failed: the mail evaluation
//! treats every failure the same way. A report on the published records tells
//! the operator which kind it was, so the resolver notes the class of each
//! failure and whoever wraps a lookup in [`observed`] reads it. Outside such a
//! wrapper the note goes nowhere.

use std::cell::Cell;

use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::op::ResponseCode;

/// The kind of a failed lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureClass {
	/// No answer in time.
	Timeout,
	/// The server answered SERVFAIL.
	ServerFailure,
	/// The server refused the query, or the connection.
	Refused,
	/// The answer failed DNSSEC validation.
	Bogus,
	/// Any other failure.
	Other,
}

impl FailureClass {
	/// The words a report uses.
	pub(crate) const fn describe(self) -> &'static str {
		match self {
			FailureClass::Timeout => "timeout",
			FailureClass::ServerFailure => "server failure",
			FailureClass::Refused => "refused",
			FailureClass::Bogus => "DNSSEC bogus",
			FailureClass::Other => "temporary",
		}
	}
}

tokio::task_local! {
	static SEEN: Cell<Option<FailureClass>>;
}

/// Note the class of a lookup that just failed.
pub(crate) fn note(class: FailureClass) {
	let _ = SEEN.try_with(|seen| seen.set(Some(class)));
}

/// Run `query` and also give the class of the last failure noted while it ran.
pub(crate) async fn observed<F: Future>(query: F) -> (F::Output, Option<FailureClass>) {
	SEEN.scope(Cell::new(None), async move {
		let output = query.await;
		(output, SEEN.with(Cell::get))
	})
	.await
}

/// The class of a resolver error.
pub(super) fn classify(error: &NetError) -> FailureClass {
	match error {
		NetError::Timeout => FailureClass::Timeout,
		NetError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => FailureClass::Timeout,
		NetError::Io(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
			FailureClass::Refused
		}
		NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => {
			FailureClass::ServerFailure
		}
		NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)) => FailureClass::Refused,
		NetError::Dns(DnsError::DnssecBogus) => FailureClass::Bogus,
		NetError::Dns(DnsError::Nsec {
			proof: Proof::Bogus,
			..
		}) => FailureClass::Bogus,
		_ => FailureClass::Other,
	}
}
