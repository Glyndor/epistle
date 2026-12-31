//! Relabelling Porkbun records: which records get the running label in their
//! note, and which are left alone whatever their text says.

use super::*;
use crate::dns::provider::RECORD_CHANGED;

/// One record as `POST /dns/retrieve/{zone}` returns it, with a note.
fn listed(id: &str, name: &str, content: &str, notes: &str) -> serde_json::Value {
	serde_json::json!({
		"id": id,
		"name": name,
		"type": "TXT",
		"content": content,
		"ttl": "600",
		"prio": "0",
		"notes": notes,
	})
}

#[tokio::test]
async fn an_owned_record_with_a_person_text_is_labelled_again() {
	let records = serde_json::json!([listed(
		"1",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		"MAIL"
	)]);
	let (provider, state) = mock(records).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 1);
	let s = state.lock().unwrap();
	let body = s.body("/dns/edit/example.org/1");
	assert_eq!(body["notes"], expected_description());
	assert_eq!(body["content"], "v=DMARC1; p=none");
	assert_eq!(body["name"], "_dmarc");
	assert_eq!(body["ttl"], 600);
	assert!(body["prio"].is_null());
}

#[tokio::test]
async fn a_record_that_changed_since_the_listing_is_not_written() {
	let first = listed("1", "_dmarc.example.org", "v=DMARC1; p=none", "MAIL");
	let mut ttl = first.clone();
	ttl["ttl"] = "60".into();
	let value = listed("1", "_dmarc.example.org", "v=DMARC1; p=reject", "MAIL");
	// A record still epistle's keeps the zone due; one that is not, or is
	// gone, is left for good.
	for (fresh, retried) in [
		(serde_json::json!([ttl]), true),
		(serde_json::json!([value]), false),
		(serde_json::json!([]), false),
	] {
		let (provider, state) = mock(fresh).await;
		state
			.lock()
			.unwrap()
			.later
			.push_back(serde_json::json!([first]));
		let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
		let outcome = provider.relabel("example.org", &owned).await;
		if retried {
			assert!(
				matches!(outcome, Err(ProviderError::Remote(reason)) if reason == RECORD_CHANGED)
			);
		} else {
			assert!(matches!(outcome, Ok(0)));
		}
		assert_eq!(state.lock().unwrap().paths().len(), 2);
	}
}

#[tokio::test]
async fn a_value_that_differs_after_the_write_is_not_written_back() {
	let first = listed("1", "_dmarc.example.org", "v=DMARC1; p=none", "");
	let after = listed("1", "_dmarc.example.org", "v=DMARC1; p=reject", "");
	let (provider, state) = mock(serde_json::json!([after])).await;
	for _ in 0..2 {
		state
			.lock()
			.unwrap()
			.later
			.push_back(serde_json::json!([first]));
	}
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 1);
	assert_eq!(
		state.lock().unwrap().paths(),
		vec![
			"/dns/retrieve/example.org",
			"/dns/retrieve/example.org",
			"/dns/edit/example.org/1",
			"/dns/retrieve/example.org"
		]
	);
}

#[tokio::test]
async fn a_caa_content_that_cannot_be_split_exactly_gives_no_edit() {
	let (provider, _state) = mock(serde_json::json!([])).await;
	for content in [
		"0  issue \"ca.example\"",
		"0 issue  \"ca.example\"",
		"0 issue \"ca  example\"",
		"0 issue \"\"",
		"0 issue ",
		"",
	] {
		let mut entry = listed("1", "example.org", content, "");
		entry["type"] = "CAA".into();
		let record: Record = serde_json::from_value(entry).expect("record");
		assert!(
			provider.relabel_body(&record, "label").is_none(),
			"{content:?}"
		);
	}
}

#[tokio::test]
async fn a_desired_record_without_a_text_is_labelled() {
	let records = serde_json::json!([listed("2", "_dmarc.example.org", "v=DMARC1; p=none", "")]);
	let (provider, state) = mock(records).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 1);
	let body = state.lock().unwrap().body("/dns/edit/example.org/2");
	assert_eq!(body["notes"], expected_description());
}

#[tokio::test]
async fn a_record_that_is_not_epistles_is_untouched_whatever_its_text() {
	let records = serde_json::json!([listed(
		"3",
		"_verify.example.org",
		"google-site-verification=abc",
		"Google Search Console"
	)]);
	let (provider, state) = mock(records).await;
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 0);
	assert_eq!(
		state.lock().unwrap().paths(),
		vec!["/dns/retrieve/example.org"]
	);
}

#[tokio::test]
async fn the_same_name_and_type_with_another_value_is_untouched() {
	let records = serde_json::json!([listed("4", "_dmarc.example.org", "v=DMARC1; p=none", "")]);
	let (provider, state) = mock(records).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=reject")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert_eq!(
		state.lock().unwrap().paths(),
		vec!["/dns/retrieve/example.org"]
	);
}

#[tokio::test]
async fn a_right_label_is_not_written_again() {
	let records = serde_json::json!([listed(
		"5",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		expected_description().as_str()
	)]);
	let (provider, state) = mock(records).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert_eq!(
		state.lock().unwrap().paths(),
		vec!["/dns/retrieve/example.org"]
	);
}

#[tokio::test]
async fn another_zone_is_refused_without_a_call() {
	let (provider, state) = mock(serde_json::json!([])).await;
	let outcome = provider.relabel("example.net", &[]).await;
	assert!(matches!(outcome, Err(ProviderError::ZoneNotFound(_))));
	assert!(state.lock().unwrap().paths().is_empty());
}

#[tokio::test]
async fn a_listing_without_a_note_field_is_untouched() {
	let mut entry = listed("6", "_dmarc.example.org", "v=DMARC1; p=none", "");
	entry.as_object_mut().expect("object").remove("notes");
	let (provider, state) = mock(serde_json::json!([entry])).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert_eq!(state.lock().unwrap().paths().len(), 1);
}

#[tokio::test]
async fn a_caa_record_is_rebuilt_only_when_nothing_is_lost() {
	let caa = |id: &str, content: &str| {
		let mut entry = listed(id, "example.org", content, "Epistle v0.0.1");
		entry["type"] = "CAA".into();
		entry
	};
	let records = serde_json::json!([
		caa("7", "0 issue \"ca.example\""),
		caa("8", "ca.example"),
		caa("9", "128 issue \"ca.example\""),
		caa("10", ""),
	]);
	let (provider, state) = mock(records).await;
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 1);
	let body = state.lock().unwrap().body("/dns/edit/example.org/7");
	assert_eq!(body["caa_tag"], "issue");
	assert_eq!(body["content"], "ca.example");
	assert_eq!(body["name"], "");
}

/// The relabel body of the listed record is the body the writer sends for
/// `record`, but for the note.
async fn sends_what_the_writer_sends(kind: &str, content: &str, prio: &str, record: DnsRecord) {
	let (provider, _state) = mock(serde_json::json!([])).await;
	let mut entry = listed("1", &record.name, content, "");
	entry["type"] = kind.into();
	entry["prio"] = prio.into();
	let entry: Record = serde_json::from_value(entry).expect("record");
	let mut expected = provider.record_fields(&record, kind).expect("fields");
	expected["notes"] = "label".into();
	assert_eq!(provider.relabel_body(&entry, "label"), Some(expected));
}

fn record(name: &str, kind: RecordKind, value: &str) -> DnsRecord {
	DnsRecord::new(name, kind, value, 600)
}

#[tokio::test]
async fn a_quoted_txt_is_sent_as_the_writer_sends_it() {
	let owned = record("_dmarc.example.org", RecordKind::Txt, "v=DMARC1; p=none");
	sends_what_the_writer_sends("TXT", "\"v=DMARC1; p=none\"", "0", owned).await;
}

#[tokio::test]
async fn a_txt_of_several_strings_is_sent_as_the_writer_sends_it() {
	let owned = record(
		"s._domainkey.example.org",
		RecordKind::Txt,
		"v=DKIM1; k=rsa; p=AAAA",
	);
	sends_what_the_writer_sends("TXT", "\"v=DKIM1; k=rsa; \" \"p=AAAA\"", "0", owned).await;
}

#[tokio::test]
async fn an_mx_is_sent_as_the_writer_sends_it() {
	let owned = record("example.org", RecordKind::Mx, "10 mail.example.org.");
	sends_what_the_writer_sends("MX", "mail.example.org.", "10", owned).await;
}

#[tokio::test]
async fn an_srv_is_sent_as_the_writer_sends_it() {
	let owned = record(
		"_imaps._tcp.example.org",
		RecordKind::Srv,
		"10 1 993 mail.example.org",
	);
	sends_what_the_writer_sends("SRV", "1 993 mail.example.org", "10", owned).await;
}

#[tokio::test]
async fn a_caa_is_sent_as_the_writer_sends_it() {
	let owned = record("example.org", RecordKind::Caa, "0 issue \"ca.example\"");
	sends_what_the_writer_sends("CAA", "0 issue \"ca.example\"", "0", owned).await;
}

#[tokio::test]
async fn a_type_the_writer_does_not_know_gives_no_edit() {
	let (provider, _state) = mock(serde_json::json!([])).await;
	for kind in ["ALIAS", "NS", "HTTPS", "SVCB"] {
		let mut entry = listed("1", "example.org", "host.example", "");
		entry["type"] = kind.into();
		let record: Record = serde_json::from_value(entry).expect("record");
		assert_eq!(provider.relabel_body(&record, "label"), None, "{kind}");
	}
}

#[tokio::test]
async fn an_unlisted_record_with_an_older_label_gets_the_running_one() {
	let records = serde_json::json!([listed(
		"1",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		"Epistle v0.0.1"
	)]);
	let (provider, state) = mock(records).await;
	let written = provider.relabel("example.org", &[]).await.expect("relabel");
	assert_eq!(written, 1);
	let s = state.lock().unwrap();
	let edits: Vec<_> = s
		.paths()
		.into_iter()
		.filter(|path| path.starts_with("/dns/edit/"))
		.collect();
	assert_eq!(edits, vec!["/dns/edit/example.org/1"]);
	assert_eq!(
		s.body("/dns/edit/example.org/1")["notes"],
		expected_description()
	);
}

#[tokio::test]
async fn a_note_the_edit_did_not_change_keeps_the_zone_due() {
	let records = serde_json::json!([listed(
		"1",
		"_dmarc.example.org",
		"v=DMARC1; p=none",
		"MAIL"
	)]);
	let (provider, state) = mock(records).await;
	state.lock().unwrap().keeps_notes = true;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let outcome = provider.relabel("example.org", &owned).await;
	assert!(matches!(outcome, Err(ProviderError::Remote(reason)) if reason == RECORD_CHANGED));
}

#[tokio::test]
async fn a_ttl_below_the_minimum_is_left_for_good() {
	let mut entry = listed("1", "_dmarc.example.org", "v=DMARC1; p=none", "MAIL");
	entry["ttl"] = "60".into();
	let (provider, state) = mock(serde_json::json!([entry])).await;
	let owned = [txt("_dmarc.example.org", "v=DMARC1; p=none")];
	let written = provider
		.relabel("example.org", &owned)
		.await
		.expect("relabel");
	assert_eq!(written, 0);
	assert!(
		!state
			.lock()
			.unwrap()
			.paths()
			.iter()
			.any(|path| path.starts_with("/dns/edit/"))
	);
}

/// Over odd contents: the edit sends a value that says what the listing says,
/// written here, or there is no edit.
#[tokio::test]
async fn an_edit_keeps_the_value_or_is_not_made() {
	let (provider, _state) = mock(serde_json::json!([])).await;
	let srv = "_imaps._tcp.example.org";
	let apex = "example.org";
	for (kind, name, prio, content, sent) in [
		("TXT", apex, "0", "v=x", Some("v=x")),
		("TXT", apex, "0", "V=X.", Some("V=X.")),
		("TXT", apex, "0", " v=x", None),
		("TXT", apex, "0", "v=x ", None),
		("TXT", apex, "0", "\"v=x\"", Some("v=x")),
		("TXT", apex, "0", "\"v=\" \"x\"", Some("v=x")),
		("TXT", apex, "0", "\"v=x\" ", None),
		("TXT", apex, "0", "\"\"v=x\"\"", Some("\"\"v=x\"\"")),
		("TXT", apex, "0", "\"\\\"v=x\\\"\"", None),
		("TXT", apex, "0", "v=\\\"x", Some("v=\\\"x")),
		("TXT", apex, "0", "\"\"", None),
		("TXT", apex, "0", "", None),
		(
			"CAA",
			apex,
			"0",
			"0 issue \"ca.example\"",
			Some("ca.example"),
		),
		("CAA", apex, "0", "0 issue CA.Example.", Some("CA.Example.")),
		("CAA", apex, "0", "0 issue \"ca.example\" ", None),
		("CAA", apex, "0", " 0 issue \"ca.example\"", None),
		("CAA", apex, "0", "0 issue \"\"ca.example\"\"", None),
		("CAA", apex, "0", "0 issue \"ca.example", None),
		("CAA", apex, "0", "0 issue \"ca.example\\\"\"", None),
		("CAA", apex, "0", "0 issue \"\"", None),
		(
			"MX",
			apex,
			"10",
			"mail.example.org",
			Some("mail.example.org"),
		),
		(
			"MX",
			apex,
			"10",
			"Mail.Example.ORG.",
			Some("Mail.Example.ORG"),
		),
		("MX", apex, "10", " mail.example.org", None),
		("MX", apex, "10", "mail.example.org ", None),
		("MX", apex, "10", "mail.example.org..", None),
		("MX", apex, "10", "", None),
		(
			"SRV",
			srv,
			"10",
			"1 993 mail.example.org",
			Some("10 1 993 mail.example.org"),
		),
		(
			"SRV",
			srv,
			"10",
			"10 1 993 Mail.Example.ORG.",
			Some("10 1 993 Mail.Example.ORG"),
		),
		("SRV", srv, "10", "1 993 mail.example.org ", None),
		("SRV", srv, "10", " 1 993 mail.example.org", None),
		("SRV", srv, "10", "1  993 mail.example.org", None),
		("SRV", srv, "20", "10 1 993 mail.example.org", None),
		("SRV", srv, "10", "\"1 993 mail.example.org\"", None),
		("SRV", srv, "10", "", None),
	] {
		let mut entry = listed("1", name, content, "");
		entry["type"] = kind.into();
		entry["prio"] = prio.into();
		let record: Record = serde_json::from_value(entry).expect("record");
		let body = provider.relabel_body(&record, "label");
		assert_eq!(
			body.as_ref().and_then(|body| body["content"].as_str()),
			sent,
			"{kind} {content:?}"
		);
	}
}
