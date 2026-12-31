//! `allow_mime_types` and `allow_only_extensions`: what passes, what is a
//! finding, that neither withdraws a block, and the protocol parts neither
//! judges.

use super::*;
use crate::antispam::attachments::tests::corpus::{self, attachment};

const PDF: &str = "Content-Type: application/pdf; name=report.pdf";

fn owned(list: &[&str]) -> Vec<String> {
	list.iter().map(|entry| entry.to_string()).collect()
}

fn policy(types: &[&str], extensions: &[&str]) -> Policy {
	Policy::from_config(
		&Attachments {
			mode: AttachmentMode::Quarantine,
			allow_mime_types: owned(types),
			allow_only_extensions: owned(extensions),
			..Attachments::default()
		},
		1 << 20,
	)
	.expect("mode is not off")
}

fn pdf(headers: &str) -> Vec<u8> {
	corpus::message(&[attachment(headers, &corpus::pdf())])
}

#[test]
fn a_listed_attachment_passes_and_the_message_text_is_not_judged() {
	let (_, decision) = policy(&["application/pdf"], &[".PDF"]).check(&pdf(PDF));
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
}

#[test]
fn no_allow_list_restricts_nothing() {
	let (_, decision) = policy(&[], &[]).check(&pdf(PDF));
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
}

#[test]
fn an_unlisted_type_or_extension_is_a_finding() {
	for policy in [policy(&["image/*"], &[]), policy(&[], &["txt"])] {
		let (_, decision) = policy.check(&pdf(PDF));
		assert_eq!(decision.action, Action::Quarantine);
		assert_eq!(decision.reasons, vec![Reason::TypeNotAllowed]);
	}
}

#[test]
fn a_nameless_attachment_has_no_listed_extension() {
	let nameless = "Content-Type: application/pdf\r\nContent-Disposition: attachment";
	let (_, decision) = policy(&[], &["pdf"]).check(&pdf(nameless));
	assert_eq!(decision.reasons, vec![Reason::TypeNotAllowed]);
}

#[test]
fn every_name_of_a_part_must_be_listed() {
	let two = "Content-Type: application/pdf; name=report.pdf\r\n\
		Content-Disposition: attachment; filename=report.txt";
	let (_, decision) = policy(&[], &["pdf"]).check(&pdf(two));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
	let (_, decision) = policy(&[], &["pdf", "txt"]).check(&pdf(two));
	assert!(!decision.reasons.contains(&Reason::TypeNotAllowed));
}

#[test]
fn an_allow_list_withdraws_no_block() {
	let message = corpus::message(&[attachment(
		"Content-Type: application/octet-stream; name=setup.exe",
		b"data",
	)]);
	let (_, decision) = policy(&[], &["exe"]).check(&message);
	assert!(decision.reasons.contains(&Reason::DangerousExtension));
	assert_eq!(decision.action, Action::Quarantine);
}

#[test]
fn the_exceptions_to_the_dangerous_list_restrict_nothing() {
	let policy = Policy::from_config(
		&Attachments {
			mode: AttachmentMode::Quarantine,
			allow_extensions: owned(&["svg"]),
			..Attachments::default()
		},
		1 << 20,
	)
	.expect("mode is not off");
	let (_, decision) = policy.check(&pdf(PDF));
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
}

const BOUNCE: &[u8] =
	b"Content-Type: multipart/report; report-type=delivery-status; boundary=r\r\n\r\n\
--r\r\nContent-Type: text/plain\r\n\r\nnot delivered\r\n\
--r\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.example.net\r\n\r\n\
Final-Recipient: rfc822; a@example.net\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n\
--r\r\nContent-Type: message/rfc822\r\n\r\nSubject: original\r\n\r\nhello\r\n\
--r--\r\n";

/// A signed message whose second part has `headers` and the base64 `body`.
fn signed(headers: &str, body: &str) -> Vec<u8> {
	format!(
		"Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=s\r\n\r\n\
		 --s\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
		 --s\r\n{headers}\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n--s--\r\n"
	)
	.into_bytes()
}

/// The start of a DER signature.
const DER: &str = "MIAGCSqGSIb3DQEHAqCAMIACAQExAAAA";

const SIGNATURE: &str = "Content-Type: application/pkcs7-signature; name=smime.p7s\r\n\
	Content-Disposition: attachment; filename=smime.p7s";

#[test]
fn a_bounce_and_a_signature_pass_every_allow_list() {
	for mode in [AttachmentMode::Quarantine, AttachmentMode::Reject] {
		let policy = Policy::from_config(
			&Attachments {
				mode,
				allow_mime_types: owned(&["application/pdf"]),
				allow_only_extensions: owned(&["pdf"]),
				..Attachments::default()
			},
			1 << 20,
		)
		.expect("mode is not off");
		for message in [BOUNCE.to_vec(), signed(SIGNATURE, DER)] {
			let (_, decision) = policy.check(&message);
			assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
		}
	}
}

#[test]
fn a_protocol_type_alone_admits_no_file() {
	let outside = corpus::message(&[attachment(
		"Content-Type: message/delivery-status",
		b"Action: failed",
	)]);
	let misnamed = signed(
		"Content-Type: application/pkcs7-signature; name=plan.docx",
		DER,
	);
	// The bytes of a PDF under the type of a signature.
	let disguised = signed(SIGNATURE, "JVBERi0xLjcKJSVFT0YK");
	for message in [outside, misnamed, disguised] {
		let (_, decision) = policy(&[], &["txt"]).check(&message);
		assert!(
			decision.reasons.contains(&Reason::TypeNotAllowed),
			"{:?}",
			decision.reasons
		);
	}
}

#[test]
fn declared_plain_text_does_not_admit_pdf_content() {
	let headers = "Content-Type: text/plain; name=note.txt";
	let raw = corpus::message(&[attachment(headers, &corpus::pdf())]);
	let (_, decision) = policy(&["text/plain"], &[]).check(&raw);
	assert_eq!(decision.action, Action::Quarantine);
	assert_eq!(decision.reasons, vec![Reason::TypeNotAllowed]);
}

#[test]
fn recognized_content_under_its_declared_type_passes() {
	let pdf_raw = pdf(PDF);
	let (_, decision) = policy(&["application/pdf"], &[]).check(&pdf_raw);
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);

	let headers = "Content-Type: image/png; name=pic.png";
	let raw = corpus::message(&[attachment(headers, &corpus::png())]);
	let (_, decision) = policy(&["image/*"], &["png"]).check(&raw);
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
}

#[test]
fn unknown_content_cannot_claim_docx() {
	const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
	let headers = format!("Content-Type: {DOCX}; name=report.docx");
	let rtf = corpus::message(&[attachment(&headers, br"{\rtf1\ansi a report}")]);
	let (_, decision) = policy(&[DOCX], &["docx"]).check(&rtf);
	assert_eq!(decision.action, Action::Quarantine);
	assert_eq!(decision.reasons, vec![Reason::TypeNotAllowed]);
}

/// Plain text has no signature: its declaration still admits it.
#[test]
fn a_listed_type_without_a_signature_passes_by_its_declaration() {
	let text = "Content-Type: text/plain; name=notes.txt";
	let message = corpus::message(&[attachment(text, b"just some notes\n")]);
	let (_, decision) = policy(&["text/plain"], &["txt"]).check(&message);
	assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
}

/// A Windows program under a signature's type and name is judged by the
/// lists like any attachment.
#[test]
fn a_program_is_not_passed_as_a_signature() {
	for name in ["smime.p7s", "payload.p7s"] {
		let headers = format!("Content-Type: application/pkcs7-signature; name={name}");
		// `MZ` and padding.
		let message = signed(&headers, "TVqQAAMAAAAEAAAA");
		let (_, decision) = policy(&[], &["txt"]).check(&message);
		assert!(
			decision.reasons.contains(&Reason::TypeNotAllowed),
			"{name}: {:?}",
			decision.reasons
		);
	}
}

/// The returned message of a bounce is judged as if the part that carries it
/// had no `Content-Disposition`: its text is not an attachment.
#[test]
fn a_bounce_that_attaches_the_original_passes_the_lists() {
	let plain = "Content-Type: message/rfc822\r\n\r\nSubject: original\r\n\r\nhello";
	// "Subject: original\r\n\r\nhello\r\n"
	let encoded = "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n\
		U3ViamVjdDogb3JpZ2luYWwNCg0KaGVsbG8NCg==";
	for original in [plain, encoded] {
		let message = String::from_utf8_lossy(BOUNCE).replace(
			plain,
			&format!("Content-Disposition: attachment\r\n{original}"),
		);
		assert!(message.contains("Content-Disposition: attachment"));
		let (_, decision) = policy(&["application/pdf"], &["pdf"]).check(message.as_bytes());
		assert_eq!(decision.action, Action::Deliver, "{:?}", decision.reasons);
	}
}

#[test]
fn under_flag_an_unlisted_attachment_is_a_warning_header() {
	let policy = Policy::from_config(
		&Attachments {
			mode: AttachmentMode::Flag,
			allow_only_extensions: owned(&["txt"]),
			..Attachments::default()
		},
		1 << 20,
	)
	.expect("mode is not off");
	let (_, decision) = policy.check(&pdf(PDF));
	assert_eq!(decision.action, Action::Flag);
	assert_eq!(
		decision.header().as_deref(),
		Some("X-Epistle-Attachment-Warning: type-not-allowed\r\n")
	);
}

#[test]
fn a_listed_extension_before_the_last_one_admits_nothing() {
	let headers = "Content-Type: application/pdf; name=invoice.pdf.exe";
	let (_, decision) = policy(&[], &["pdf"]).check(&pdf(headers));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
}

/// With no `Content-Type` the part is `text/plain`, which a list of types
/// has to name, while its name alone satisfies a list of extensions.
#[test]
fn a_part_with_no_content_type_is_judged_as_plain_text() {
	let headers = "Content-Disposition: attachment; filename=a.pdf";
	let (_, decision) = policy(&["application/pdf"], &[]).check(&pdf(headers));
	assert!(decision.reasons.contains(&Reason::TypeNotAllowed));
	let (_, decision) = policy(&[], &["pdf"]).check(&pdf(headers));
	assert!(!decision.reasons.contains(&Reason::TypeNotAllowed));
}
