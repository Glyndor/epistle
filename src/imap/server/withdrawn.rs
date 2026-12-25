//! A session signed in as an account that has since been disabled or removed,
//! or whose credentials were reset, ends with an untagged `BYE` instead of
//! running its next command or pushing the next change it polled for. Another
//! account created under the same name is not the one that signed in.

use super::*;

/// What a session gets when its account was withdrawn, before the close.
const WITHDRAWN: &[u8] = b"* BYE account no longer available\r\n";

impl Server {
	/// When `session` is signed in as an account the directory no longer lets
	/// act, or that is no longer the account that signed in
	/// ([`crate::smtp::directory::Directory::session_is_current`]), tell the
	/// client and return `true`: the connection ends here. Read from the live
	/// handle, not the session's own directory, which is the one of the
	/// moment the connection was accepted.
	pub(super) async fn end_if_withdrawn<S>(
		&self,
		stream: &mut S,
		clock: &SessionClock,
		session: &Session,
	) -> bool
	where
		S: AsyncWrite + Unpin + ?Sized,
	{
		let Some((account, signed_in_as)) = session.signed_in_identity() else {
			return false;
		};
		if self.directory.session_is_current(account, signed_in_as) {
			return false;
		}
		tracing::info!("closing an IMAP session whose account was withdrawn");
		let _ = response_writer::write_response(stream, WITHDRAWN, clock, true).await;
		true
	}
}
