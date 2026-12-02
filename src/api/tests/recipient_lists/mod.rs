//! The `allow_to` and `deny_to` lists of an account over the API and JMAP:
//! `POST /api/v1/send` and `EmailSubmission/set` refuse a recipient the
//! account's lists do not admit, with `403` and the stable code
//! `recipient_not_allowed`, and a recipient beside it still goes through. The
//! same two routes hold the account to the `deny_recipients` lists of its
//! scopes and to the lists of the local recipient about its sender.

mod jmap_submission;
mod send;
mod support;
