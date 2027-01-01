//! `EmailSubmission/set` (RFC 8621 §7.5) and the queue plumbing.

use serde_json::{Value, json};

use super::super::Principal;
use super::super::state::ApiState;
use super::objects;
use crate::api::new_recipients::CapRefusal;

use crate::smtp::directory::sender_field::{SenderRefusal, owned_sender_addresses};
use crate::smtp::trace::ensure_submission_headers;
use crate::util::address_reason::list::Malformed;

mod recipients;

/// `EmailSubmission/set` (RFC 8621 §7.5): queue stored emails for delivery.
pub(super) fn email_submission_set(
	state: &ApiState,
	principal: &Principal,
	args: &Value,
	call_id: &str,
) -> Value {
	let Some(account) = args.get("accountId").and_then(Value::as_str) else {
		return json!(["error", { "type": "invalidArguments" }, call_id]);
	};
	let Some(view) = state.accounts().into_iter().find(|a| a.name == account) else {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	};
	if !principal.admits_account(&view.name, &view.addresses) {
		return json!(["error", { "type": "accountNotFound" }, call_id]);
	}
	// The state of submissions is the constant "0" (`oldState` below), so a
	// call that names any other state changes nothing.
	let expected = match super::state::if_in_state(args, call_id) {
		Ok(expected) => expected,
		Err(error) => return error,
	};
	if expected.is_some_and(|expected| expected != "0") {
		return json!(["error", { "type": "stateMismatch" }, call_id]);
	}
	let mut created = serde_json::Map::new();
	let mut not_created = serde_json::Map::new();
	if let Some(create) = args.get("create").and_then(Value::as_object) {
		for (creation_id, submission) in create {
			match submit_email(state, principal, account, &view.addresses, submission) {
				Ok(id) => {
					created.insert(
						creation_id.clone(),
						super::email_submission_undo::created(state, account, &id),
					);
				}
				Err(refusal) => {
					not_created.insert(creation_id.clone(), refusal.to_json());
				}
			}
		}
	}
	let mut response = json!({
		"accountId": account, "oldState": "0", "newState": "0",
		"created": created, "notCreated": not_created,
	});
	// The update is only for taking a held submission back; a request with
	// none is answered as it always was.
	if let Some(update) = args.get("update").and_then(Value::as_object) {
		let (updated, not_updated) =
			super::email_submission_undo::updates(state, principal, account, update);
		response["updated"] = Value::Object(updated);
		response["notUpdated"] = Value::Object(not_updated);
	}
	json!(["EmailSubmission/set", response, call_id])
}

/// Submit one email: read it, build the envelope, route it like SMTP
/// submission (DKIM for remote mail, local recipients to their mailboxes).
fn submit_email(
	state: &ApiState,
	principal: &Principal,
	account: &str,
	addresses: &[String],
	submission: &Value,
) -> Result<String, Refusal> {
	// An account whose sending is switched off submits nothing, whatever
	// the envelope says (RFC 8621 section 7.5.2, `forbiddenToSend`).
	if !state.can_send(account) {
		return Err(Refusal {
			kind: "forbiddenToSend",
			description: Some("sending is turned off for this account".to_string()),
			property: None,
		});
	}
	let email_id = submission
		.get("emailId")
		.and_then(Value::as_str)
		.ok_or("invalidProperties")?;
	let raw = objects::find_email_raw(state.data_dir(), account, email_id, state.crypto())
		.ok_or_else(
			|| match objects::may_exist(state.data_dir(), account, [email_id]) {
				true => "serverFail",
				false => "notFound",
			},
		)?;
	crate::smtp::identification::reject_ambiguous_headers(&raw).map_err(|refusal| Refusal {
		kind: "forbiddenToSend",
		description: Some(refusal.message().to_string()),
		property: None,
	})?;
	let headers = String::from_utf8_lossy(&raw);
	let envelope = submission.get("envelope");
	// RFC 8621 section 7.5: without an envelope, MAIL FROM is the Sender
	// header if there is one, else the From header. The null reverse path
	// is for bounces only and never comes out of a missing envelope. Either
	// address is checked below like an explicit one.
	let mail_from = match envelope
		.and_then(|e| e.get("mailFrom"))
		.and_then(|m| m.get("email"))
		.and_then(Value::as_str)
	{
		Some(email) => email.to_string(),
		None => ["sender", "from"]
			.into_iter()
			.find_map(|name| {
				objects::header_value(&headers, name)
					.and_then(|value| objects::header_emails(&value).into_iter().next())
			})
			.unwrap_or_default(),
	};
	let recipients = recipients::named(envelope, &headers, state.max_recipients())?;
	// A recipient that does not parse is refused here, with every such
	// address as the client wrote it (bounded), before any budget is charged,
	// any evidence is kept or any message is held or stored. The REST route
	// applies the same check.
	if let Some(malformed) =
		crate::util::address_reason::list::Malformed::of(recipients.iter().map(String::as_str))
	{
		return Err(Refusal::not_valid_addresses(&malformed));
	}
	// The envelope is made of lowercase addresses whatever case the client or
	// the stored headers spelled; the headers themselves are never rewritten.
	let mail_from = crate::util::address::normalize(&mail_from);
	let recipients: Vec<String> = recipients
		.iter()
		.map(|address| crate::util::address::normalize(address))
		.collect();
	if recipients.is_empty() {
		return Err("noRecipients".into());
	}
	// Send-as guard: the envelope mailFrom must belong to the account on whose
	// behalf the bearer authenticated, matching what SMTP enforces at
	// `src/smtp/session/mod.rs:379`. Empty mailFrom is the null reverse path
	// (JMAP `Envelope.mailFrom.email: null`), legal for bounces; a non-empty
	// mailFrom that does not parse, or that the account does not own, is
	// rejected with the RFC 8621 §7.5.2 `forbiddenFrom` error.
	crate::api::mail_from::check_mail_from(state, account, &mail_from).map_err(|refusal| {
		match refusal {
			crate::api::mail_from::MailFromRefusal::Invalid => "invalidEmail",
			crate::api::mail_from::MailFromRefusal::NotOwned => "forbiddenFrom",
		}
	})?;
	// The same rule for the message itself: its single From must be an
	// address the account owns (RFC 8621 section 7.5.2, `forbiddenFrom`).
	if !crate::api::mail_from::owns_author(state, account, &raw) {
		return Err("forbiddenFrom".into());
	}
	// The account may own an address in a domain the credential does not
	// reach (a list it is a member of): the sender, the author and the
	// `Sender` field are each held to the key's domains, as
	// `POST /api/v1/send` holds them. Before any evidence is prepared or any
	// budget is asked for. The null reverse path names no domain and is
	// outside every declared one, so a confined key cannot use it.
	let senders = check_reach(state, principal, account, &raw, &mail_from)?;
	// Stamp Message-ID and Date on the queued copy when the client did not
	// include them. Domain is the envelope's MAIL FROM, falling back to the
	// first configured domain when the envelope has none (the null reverse
	// path, bounces and similar).
	let stamp_domain = mail_from
		.rsplit_once('@')
		.map(|(_, d)| d.to_ascii_lowercase())
		.or_else(|| state.domains().first().map(|d| d.to_ascii_lowercase()))
		.unwrap_or_else(|| "localhost".to_string());
	let stamped = ensure_submission_headers(&raw, &stamp_domain, std::time::SystemTime::now());
	// RFC 8621 section 7.5: the Bcc header never leaves; those recipients
	// are on the envelope.
	let stamped = crate::smtp::trace::strip_bcc(&stamped);
	// The draft is the client's own message, so it may carry a trace
	// header of its own; this submission is not that hop.
	let stamped = crate::smtp::trace::strip_headers(&stamped, &["received"]);
	// The class: the `epistle:class` extension property, else the account
	// default; never the message, whose class header is removed here.
	let explicit = match submission.get("epistle:class") {
		None | Some(Value::Null) => None,
		Some(value) => Some(
			value
				.as_str()
				.and_then(crate::evidence::MailClass::parse)
				.ok_or(Refusal {
					kind: "invalidProperties",
					description: Some(
						"epistle:class must be transactional, marketing or personal".into(),
					),
					property: None,
				})?,
		),
	};
	// The account writes only to the recipients its `allow_to` and `deny_to`
	// lists and the `deny_recipients` lists of its scopes admit, and only to
	// those whose own lists accept the envelope sender (checked above to be
	// the account's), as on SMTP submission and `POST /api/v1/send`. The
	// description starts with the stable code `recipient_not_allowed`.
	if let Some(recipient) = state
		.refused_recipient(account, &recipients)
		.or_else(|| state.recipient_refusing_sender(&mail_from, &recipients))
	{
		return Err(Refusal {
			kind: "forbiddenToSend",
			description: Some(format!(
				"recipient_not_allowed: sending to {recipient} is not allowed for this account"
			)),
			property: None,
		});
	}
	let mut queued = crate::smtp::session::AcceptedMessage {
		reverse_path: mail_from.clone(),
		recipients,
		data: stamped,
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: true,
		no_dsn: Vec::new(),
	};
	// The class bound to the API key that sent the request is a floor, as it
	// is for `POST /api/v1/send`: a key made for notices cannot send mail
	// that skips their evidence by going through JMAP.
	let sources = state.class_sources_for_key(
		principal
			.credential()
			.map(|credential| credential.token.as_str()),
		account,
		explicit,
	);
	let prepared = crate::evidence::submission::prepare(
		&mut queued,
		sources,
		Some(state.data_dir()),
		state.identification(),
		state.directory_snapshot().as_deref(),
	)
	.map_err(|refusal| Refusal {
		kind: if refusal.is_temporary() {
			"serverFail"
		} else {
			"forbiddenToSend"
		},
		description: Some(refusal.message().to_string()),
		property: None,
	})?;
	if queued.recipients.is_empty() {
		return Err(Refusal {
			kind: "forbiddenToSend",
			description: Some("every recipient is on the suppression list".into()),
			property: None,
		});
	}
	let crate::smtp::session::AcceptedMessage {
		recipients,
		data: stamped,
		..
	} = queued;
	// The size cap of the sending account, its tenant and its domains, below
	// the server's `max_message_size`.
	if let Err(reached) = state
		.store()
		.handle()
		.current()
		.admit_message(account, stamped.len() as u64)
	{
		reached.log(account);
		return Err(Refusal {
			kind: "tooLarge",
			description: Some(reached.to_string()),
			property: None,
		});
	}
	if crate::api::quota::over_recipient_size_cap(state, &recipients, stamped.len() as u64) {
		return Err(Refusal {
			kind: "tooLarge",
			description: Some("the message is over the size limit of a recipient".into()),
			property: None,
		});
	}
	// Submission rate limits: the per-account limit and every tenant of
	// the account or of an address the message is sent under, on the
	// limiters SMTP and `POST /api/v1/send` charge. Asked here so a sender
	// with no room left is refused before anything is recorded; charged one
	// unit per recipient just before the message is handed on, and given
	// back when it is refused there. `rateLimit` is the RFC 8620 section
	// 5.3 error for a rate limit.
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0);
	let budget = state.submission_budget(account, &[addresses, &senders].concat());
	if !budget.has_room(now) {
		return Err(rate_limited());
	}
	// Record recipients even without a cap so replies remain known. The
	// rolling 24h cap uses the same reservation lock as SMTP and REST. The
	// account name is the JMAP `accountId` argument: the client is
	// acting on behalf of itself, so the per-day ceiling lives there.
	// `tooManyRecipients` is the JMAP error type that names the
	// resource; RFC 8621 §3.6.2 carries it through. The on-wire error
	// keeps the same wording as the SMTP / REST paths so an operator
	// reading either log can correlate by the message.
	match crate::api::new_recipients::reserve(state, account, &recipients, false) {
		Ok(()) => {}
		Err(CapRefusal::Limited) => return Err("tooManyRecipients".into()),
		Err(CapRefusal::Unavailable) => {
			return Err(Refusal {
				kind: "serverUnavailable",
				description: Some("the new-recipient limit cannot be checked right now".into()),
				property: None,
			});
		}
	}
	// A full local mailbox is refused now, not bounced days later
	// (RFC 8620 §5.3 `overQuota`).
	if crate::api::quota::full_recipient(state, &recipients, stamped.len() as u64).is_some() {
		return Err("overQuota".into());
	}
	// Save a copy of what the account submitted into its `Sent`
	// folder when the JMAP request does not already place the
	// Email there. The check inspects `onSuccessUpdateEmail`:
	// when the client asks the server to move or copy the email
	// into Sent as part of the submission, the saver must not
	// produce a second copy. The same `save_sent` per-account and
	// per-request gates the SMTP and `/api/v1/send` paths.
	let request_save_sent = submission
		.get("saveSent")
		.and_then(Value::as_bool)
		.or_else(|| submission.get("save_sent").and_then(Value::as_bool));
	let jmap_email_in_sent = submission
		.get("onSuccessUpdateEmail")
		.and_then(Value::as_object)
		.and_then(|update| update.get("mailboxIds"))
		.and_then(Value::as_object)
		.is_some_and(|ids| {
			let sent = crate::imap::special_use::sent_folder(state.data_dir(), account);
			ids.keys().any(|key| key.eq_ignore_ascii_case(&sent))
		});
	let sent_copy = prepared.class.allows_sent_copy().then(|| stamped.clone());
	let message = crate::smtp::session::AcceptedMessage {
		reverse_path: mail_from,
		recipients,
		data: stamped,
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		// The account logged in and owns the sender address.
		sender_verified: true,
		no_dsn: Vec::new(),
	};
	let recipient_count = u32::try_from(message.recipients.len()).unwrap_or(u32::MAX);
	let charge = budget
		.charge(recipient_count, now)
		.map_err(|_| rate_limited())?;
	let id = match state.submit(
		account,
		message,
		&crate::smtp::sink::Submission::of_class(prepared.class),
	) {
		Ok(id) => id,
		Err(error) => {
			charge.refund();
			return Err(match error {
				crate::smtp::sink::SinkError::MailboxFull(_) => "overQuota".into(),
				// RFC 8621 section 7.5.2: the server refuses to send this message.
				crate::smtp::sink::SinkError::VirusDetected(signature) => Refusal {
					kind: "forbiddenToSend",
					description: Some(format!("message rejected: virus detected ({signature})")),
					property: None,
				},
				crate::smtp::sink::SinkError::AttachmentRefused(reasons) => Refusal {
					kind: "forbiddenToSend",
					description: Some(format!("attachment type not accepted ({reasons})")),
					property: None,
				},
				// RFC 8621 section 7.5: the recipient does not exist here.
				crate::smtp::sink::SinkError::Gone(recipient) => {
					Refusal::invalid_recipients(&recipient)
				}
				crate::smtp::sink::SinkError::Unavailable(_) => "serverFail".into(),
				crate::smtp::sink::SinkError::ScanTooLarge => Refusal {
					kind: "forbiddenToSend",
					description: Some("message too large for the content scan".into()),
					property: None,
				},
				crate::smtp::sink::SinkError::TooManyHeaderFields => Refusal {
					kind: "forbiddenToSend",
					description: Some("message has too many header fields".into()),
					property: None,
				},
				crate::smtp::sink::SinkError::ScanUnavailable => Refusal {
					kind: "serverFail",
					description: Some("content scan unavailable, try again later".into()),
					property: None,
				},
				crate::smtp::sink::SinkError::EvidenceUnavailable(_) => Refusal {
					kind: "serverUnavailable",
					description: Some(
						"transactional mail cannot be recorded as evidence right now".into(),
					),
					property: None,
				},
			});
		}
	};
	// Save the Sent copy unless the JMAP submission already places
	// the email in Sent, or the caller opted out with `saveSent:
	// false`, or the account-wide setting is off.
	// Transactional mail is never copied to Sent.
	if !jmap_email_in_sent && let Some(sent_copy) = sent_copy {
		state.save_sent_copy(account, &sent_copy, request_save_sent);
	}
	Ok(id.to_string())
}

/// Hold every address the message is sent under to the account that sends it
/// and to the domains of the credential: the envelope sender, the author and
/// the `Sender` field, the three `POST /api/v1/send` asks the same of.
/// Returns those addresses, whose tenants the submission is charged to.
fn check_reach(
	state: &ApiState,
	principal: &Principal,
	account: &str,
	raw: &[u8],
	mail_from: &str,
) -> Result<Vec<String>, Refusal> {
	// The rule SMTP submission applies to the same field. A `Sender` field
	// that names no address is not one that passed.
	let sender_field = owned_sender_addresses(raw, |address| state.owns_address(account, address))
		.map_err(|refusal| match refusal {
			SenderRefusal::Invalid => "invalidEmail",
			SenderRefusal::Unreadable | SenderRefusal::NotOwned => "forbiddenFrom",
		})?;
	let mut senders = crate::dmarc::author::all_addresses(raw);
	senders.extend(sender_field);
	senders.push(mail_from.to_string());
	if senders.iter().all(|sender| principal.admits_sender(sender)) {
		Ok(senders)
	} else {
		Err("forbiddenFrom".into())
	}
}

/// The `rateLimit` SetError for a submission over one of its rate limits.
fn rate_limited() -> Refusal {
	Refusal {
		kind: "rateLimit",
		description: Some(crate::smtp::submission_budget::RATE_LIMITED.to_string()),
		property: None,
	}
}

/// A `SetError` (RFC 8620 section 5.3): its type, and a description when
/// the type alone does not say why.
struct Refusal {
	kind: &'static str,
	description: Option<String>,
	/// A property the refusal carries beside its type, as RFC 8621 section
	/// 7.5 gives `invalidRecipients` its list of addresses.
	property: Option<(&'static str, Value)>,
}

impl From<&'static str> for Refusal {
	fn from(kind: &'static str) -> Self {
		Refusal {
			kind,
			description: None,
			property: None,
		}
	}
}

impl Refusal {
	/// `invalidRecipients` with the one address the client wrote.
	fn invalid_recipients(recipient: &str) -> Self {
		Refusal {
			kind: "invalidRecipients",
			description: Some(format!(
				"{} does not exist on this server.",
				crate::util::address_reason::list::escape(recipient)
			)),
			property: Some(("invalidRecipients", json!([recipient]))),
		}
	}

	/// `invalidRecipients` with the addresses of the envelope that do not
	/// parse, in the order the client gave them, bounded by [`Malformed`].
	fn not_valid_addresses(malformed: &Malformed) -> Self {
		Refusal {
			kind: "invalidRecipients",
			description: Some(format!("not a valid address: {}.", malformed.line())),
			property: Some(("invalidRecipients", json!(malformed.named()))),
		}
	}

	fn to_json(&self) -> Value {
		let mut out = match &self.description {
			Some(description) => json!({ "type": self.kind, "description": description }),
			None => json!({ "type": self.kind }),
		};
		if let Some((name, value)) = &self.property {
			out[*name] = value.clone();
		}
		out
	}
}

#[cfg(test)]
mod tests;
