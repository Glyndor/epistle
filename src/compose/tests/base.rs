//! The builder's output, read back with the same MIME parser JMAP uses.

use super::*;
use mail_parser::{MessageParser, PartKind};

fn attachment(kind: &str, data: &[u8], name: Option<&str>) -> Leaf {
	Leaf {
		content_type: kind.to_string(),
		content: Content::Bytes(data.to_vec()),
		disposition: Some(Disposition::Attachment),
		name: name.map(str::to_string),
		content_id: None,
	}
}

fn build(bodies: Bodies) -> Vec<u8> {
	let headers = vec![unstructured("Subject", "s").expect("subject")];
	write(&headers, &bodies.assemble()).expect("write")
}

/// The content type of every part, depth first, as `type/subtype`.
fn shape(raw: &[u8]) -> Vec<String> {
	let message = MessageParser::default().parse(raw).expect("parse");
	message
		.root()
		.parts()
		.map(|part| {
			let ct = part.content_type().expect("content type");
			format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or(""))
		})
		.collect()
}

#[test]
fn text_html_inline_and_attachment_nest_as_mixed_alternative_related() {
	let mut inline = attachment("image/png", b"\x89PNG", Some("logo.png"));
	inline.disposition = Some(Disposition::Inline);
	inline.content_id = Some("logo@x".into());
	let raw = build(Bodies {
		text: Some(Leaf::text("plain", "hi")),
		html: Some(Leaf::text("html", "<img src=\"cid:logo@x\">")),
		inline: vec![inline],
		attachments: vec![attachment("application/pdf", b"%PDF-1", Some("a.pdf"))],
	});
	assert_eq!(
		shape(&raw),
		[
			"multipart/mixed",
			"multipart/alternative",
			"text/plain",
			"multipart/related",
			"text/html",
			"image/png",
			"application/pdf"
		]
	);
	let text = String::from_utf8_lossy(&raw);
	assert!(text.contains("Content-ID: <logo@x>\r\n"), "{text}");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let related = message
		.root()
		.parts()
		.find(|part| {
			part.content_type()
				.is_some_and(|ct| ct.subtype() == Some("related"))
		})
		.expect("related part");
	let related_type = related.content_type().expect("related content type");
	assert_eq!(related_type.attribute("type"), Some("text/html"));
	assert!(related_type.attribute("boundary").is_some());
}

#[test]
fn related_type_uses_multipart_root_content_type() {
	let raw = write(
		&[],
		&multipart(
			"RELATED",
			vec![multipart(
				"alternative",
				vec![Part::Leaf(Leaf::text("plain", "x"))],
			)],
		),
	)
	.expect("write");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let related = message.root().parts().next().expect("related part");
	let ct = related.content_type().expect("related content type");
	assert_eq!(ct.attribute("type"), Some("multipart/alternative"));
	assert!(ct.attribute("boundary").is_some());
}

#[test]
fn mixed_and_alternative_have_no_type_parameter() {
	let raw = write(
		&[],
		&multipart(
			"mixed",
			vec![multipart(
				"alternative",
				vec![Part::Leaf(Leaf::text("plain", "x"))],
			)],
		),
	)
	.expect("write");
	let message = MessageParser::default().parse(&raw).expect("parse");
	for part in message.root().parts() {
		let ct = part.content_type().expect("content type");
		assert_eq!(ct.attribute("type"), None);
	}
}

#[test]
fn related_takes_its_type_from_the_first_part() {
	let raw = write(
		&[],
		&multipart(
			"related",
			vec![
				Part::Leaf(Leaf::text("plain", "plain")),
				Part::Leaf(Leaf::text("html", "<p>html</p>")),
			],
		),
	)
	.expect("write");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let ct = message.root().content_type().expect("content type");
	assert_eq!(ct.attribute("type"), Some("text/plain"));
}

#[test]
fn related_takes_a_nested_first_part_as_its_multipart_type() {
	let raw = write(
		&[],
		&multipart(
			"related",
			vec![
				multipart("ALTERNATIVE", vec![Part::Leaf(Leaf::text("plain", "x"))]),
				Part::Leaf(Leaf::text("html", "<p>x</p>")),
			],
		),
	)
	.expect("write");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let ct = message.root().content_type().expect("content type");
	assert_eq!(ct.attribute("type"), Some("multipart/alternative"));
}

#[test]
fn an_empty_related_has_no_type_parameter() {
	let raw = write(&[], &multipart("related", Vec::new())).expect("write");
	let text = String::from_utf8_lossy(&raw);
	assert!(!text.contains("type=\""), "{text}");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let ct = message.root().content_type().expect("content type");
	assert_eq!(ct.attribute("type"), None);
}

#[test]
fn related_refuses_a_first_part_type_with_parameters_in_it() {
	let mut first = Leaf::text("html", "x");
	first.content_type = "text/html\"; x=y".to_string();
	assert!(matches!(
		write(&[], &multipart("related", vec![Part::Leaf(first)])),
		Err(ComposeError::ContentType(_))
	));
}

#[test]
fn no_body_is_one_empty_text_part_and_lone_inline_parts_are_attached() {
	assert_eq!(shape(&build(Bodies::default())), ["text/plain"]);
	let mut inline = attachment("image/png", b"x", None);
	inline.content_id = Some("c".into());
	let raw = build(Bodies {
		inline: vec![inline],
		..Bodies::default()
	});
	assert_eq!(shape(&raw), ["multipart/mixed", "text/plain", "image/png"]);
}

#[test]
fn text_outside_ascii_and_long_lines_round_trip_through_quoted_printable() {
	let body = format!("Grüße, {}\n= trailing space \nend", "x".repeat(300));
	let raw = build(Bodies {
		text: Some(Leaf::text("plain", &body)),
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(text.contains("Content-Transfer-Encoding: quoted-printable"));
	assert!(
		text.split("\r\n").all(|line| line.len() <= 76),
		"every encoded line fits in 76 characters"
	);
	let message = MessageParser::default().parse(&raw).expect("parse");
	assert_eq!(
		message.body_text(0).expect("text").as_ref(),
		body.replace('\n', "\r\n")
	);
}

#[test]
fn binary_attachments_round_trip_byte_for_byte() {
	let data: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
	let raw = build(Bodies {
		attachments: vec![attachment("application/octet-stream", &data, Some("b.bin"))],
		..Bodies::default()
	});
	let message = MessageParser::default().parse(&raw).expect("parse");
	let part = message.attachments().next().expect("attachment");
	assert_eq!(part.decoded().as_ref(), data.as_slice());
}

#[test]
fn an_attachment_name_keeps_only_its_last_component() {
	for (input, expected) in [
		("../../x", "x"),
		("/etc/passwd", "passwd"),
		("C:\\dir\\y.txt", "y.txt"),
		("a/b\\c.txt", "c.txt"),
		("plain name.txt", "plain name.txt"),
	] {
		let raw = build(Bodies {
			attachments: vec![attachment("application/octet-stream", b"x", Some(input))],
			..Bodies::default()
		});
		let text = String::from_utf8_lossy(&raw);
		assert!(text.contains(&format!("name=\"{expected}\"")), "{text}");
		assert!(text.contains(&format!("filename=\"{expected}\"")), "{text}");
	}
}

#[test]
fn an_attachment_name_with_unicode_and_directories_is_encoded_safely() {
	let raw = build(Bodies {
		attachments: vec![attachment(
			"application/pdf",
			b"%PDF",
			Some("dir/Überweisung.pdf"),
		)],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(
		text.contains("filename*=utf-8''%C3%9Cberweisung.pdf"),
		"{text}"
	);
	assert!(!text.contains("%2F"), "{text}");
}

#[test]
fn a_long_attachment_name_does_not_encode_or_preserve_directories() {
	let name = format!("dir/{}", "x".repeat(70));
	let raw = build(Bodies {
		attachments: vec![attachment("application/pdf", b"%PDF", Some(&name))],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(!text.contains("%2F"), "{text}");
	assert!(!text.contains("dir"), "{text}");
	assert!(text.contains("filename*0*=utf-8''"), "{text}");
	assert!(text.contains("filename*1*="), "{text}");
}

#[test]
fn a_name_with_no_last_component_is_called_attachment() {
	for input in ["", "..", ".", "dir/", "a/..", "\\"] {
		let raw = build(Bodies {
			attachments: vec![attachment("application/octet-stream", b"x", Some(input))],
			..Bodies::default()
		});
		let text = String::from_utf8_lossy(&raw);
		assert!(text.contains("name=\"attachment\""), "{text}");
		assert!(text.contains("filename=\"attachment\""), "{text}");
	}
}

#[test]
fn a_quote_in_an_attachment_name_is_encoded_and_read_back() {
	let raw = build(Bodies {
		attachments: vec![attachment(
			"application/octet-stream",
			b"x",
			Some("dir/x\"y.txt"),
		)],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(!text.contains("filename=\"x\"y.txt\""), "{text}");
	assert!(text.contains("filename*=utf-8''x%22y.txt"), "{text}");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let part = message.attachments().next().expect("attachment");
	assert_eq!(part.attachment_name(), Some("x\"y.txt"));
}

#[test]
fn a_named_leaf_without_disposition_has_only_its_content_type_name() {
	let mut leaf = attachment("image/png", b"x", Some("dir/logo.png"));
	leaf.disposition = None;
	let raw = build(Bodies {
		attachments: vec![leaf],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(text.contains("name=\"logo.png\""), "{text}");
	assert!(!text.contains("Content-Disposition:"), "{text}");
}

#[test]
fn a_line_break_in_the_directory_part_is_still_refused() {
	let result = write(
		&[],
		&Part::Leaf(attachment(
			"application/octet-stream",
			b"x",
			Some("a\r\nX-Injected: 1/b.txt"),
		)),
	);
	assert_eq!(result.unwrap_err(), ComposeError::HeaderBreak);
}

#[test]
fn long_or_non_ascii_file_names_use_rfc_2231_and_read_back() {
	let name = format!("Überweisung {} März.pdf", "lang ".repeat(20));
	let raw = build(Bodies {
		attachments: vec![attachment("application/pdf", b"%PDF", Some(&name))],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(text.contains("filename*0*=utf-8''"), "{text}");
	assert!(text.split("\r\n").all(|line| line.len() <= 78), "{text}");
	let message = MessageParser::default().parse(&raw).expect("parse");
	let part = message.attachments().next().expect("attachment");
	assert_eq!(part.attachment_name(), Some(name.as_str()));
}

#[test]
fn an_attached_message_stays_unencoded() {
	let inner = "From: a@x\nSubject: inner é\n\nbody\n".as_bytes();
	let raw = build(Bodies {
		attachments: vec![attachment("message/rfc822", inner, None)],
		..Bodies::default()
	});
	let text = String::from_utf8_lossy(&raw);
	assert!(text.contains("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: 8bit"));
	let message = MessageParser::default().parse(&raw).expect("parse");
	assert!(matches!(
		message.part(2).expect("part").kind(),
		PartKind::Message(_)
	));
	let long = format!("Subject: {}\r\n\r\nx", "y".repeat(1000));
	let refused = write(
		&[],
		&Part::Leaf(attachment("message/rfc822", long.as_bytes(), None)),
	);
	assert_eq!(refused.unwrap_err(), ComposeError::LongLine);
}

#[test]
fn line_breaks_and_multipart_leaves_are_refused() {
	assert_eq!(
		unstructured("Subject", "a\r\nBcc: x@y").unwrap_err(),
		ComposeError::HeaderBreak
	);
	assert_eq!(
		structured("In-Reply-To", "<a@b>\nX: y").unwrap_err(),
		ComposeError::HeaderBreak
	);
	assert_eq!(
		address_list("To", &["a@b\r\nBcc: c@d".into()]).unwrap_err(),
		ComposeError::HeaderBreak
	);
	let named = attachment("text/plain", b"x", Some("a\r\nX-Evil: 1"));
	assert_eq!(
		write(&[], &Part::Leaf(named)).unwrap_err(),
		ComposeError::HeaderBreak
	);
	let multipart_leaf = attachment("multipart/mixed", b"x", None);
	assert!(matches!(
		write(&[], &Part::Leaf(multipart_leaf)),
		Err(ComposeError::ContentType(_))
	));
	let mut bad_cid = attachment("image/png", b"x", None);
	bad_cid.content_id = Some("a> <b".into());
	assert_eq!(
		write(&[], &Part::Leaf(bad_cid)).unwrap_err(),
		ComposeError::ContentId
	);
}

#[test]
fn ascii_values_fold_at_78_and_others_become_encoded_words() {
	let long = "word ".repeat(40);
	let line = unstructured("Subject", long.trim_end()).expect("fold");
	assert!(line.split("\r\n").all(|l| l.len() <= 78), "{line}");
	assert_eq!(
		line.replace("\r\n", ""),
		format!("Subject: {}", long.trim_end())
	);
	assert_eq!(
		unstructured("Subject", "Grüße").expect("encode"),
		"Subject: =?UTF-8?B?R3LDvMOfZQ==?=\r\n"
	);
}

#[test]
fn a_missing_content_type_comes_from_the_bytes_then_the_name() {
	assert_eq!(
		content_type_for(Some("x.bin"), b"%PDF-1.7"),
		"application/pdf"
	);
	assert_eq!(content_type_for(Some("photo.JPG"), b"??"), "image/jpeg");
	assert_eq!(
		content_type_for(Some("r.docx"), b"PK\x03\x04"),
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	);
	assert_eq!(
		content_type_for(Some("r.pdf"), b"PK\x03\x04"),
		"application/zip"
	);
	assert_eq!(content_type_for(None, b"??"), "application/octet-stream");
}

#[test]
fn a_folded_address_is_unfolded_and_folded_again_without_a_blank_line() {
	let name = crate::util::encoded_word::encode(&"é".repeat(30));
	assert!(name.contains("\r\n "), "a long name arrives folded");
	let line = address_list("To", &[format!("{name} <jane@example.org>")]).expect("folded");
	assert!(!line.contains("\r\n\r\n"), "{line:?}");
	assert!(
		line.split("\r\n")
			.skip(1)
			.all(|l| l.is_empty() || l.starts_with(' '))
	);
}
