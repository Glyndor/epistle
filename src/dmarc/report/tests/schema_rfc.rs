use super::schema::{record, xml};
use super::*;
use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};
use std::net::IpAddr;

#[derive(Debug)]
struct Node {
	name: String,
	text: String,
	children: Vec<Node>,
}

#[derive(Clone, Copy)]
enum Kind {
	Integer,
	Decimal,
	Text,
	Alignment,
	Disposition,
	Dmarc,
	Override,
	Ip,
	Dkim,
	SpfScope,
	Spf,
	Complex(&'static [Field]),
}

#[derive(Clone, Copy)]
struct Field {
	name: &'static str,
	min: usize,
	max: usize,
	kind: Kind,
}

const fn f(name: &'static str, min: usize, max: usize, kind: Kind) -> Field {
	Field {
		name,
		min,
		max,
		kind,
	}
}
const ONE: usize = 1;
const MANY: usize = usize::MAX;

fn integer(s: &str) -> bool {
	s.parse::<i64>().is_ok()
}
fn decimal(s: &str) -> bool {
	s.parse::<f64>().is_ok()
}
fn alignment(s: &str) -> bool {
	matches!(s, "r" | "s")
}
fn disposition(s: &str) -> bool {
	matches!(s, "none" | "quarantine" | "reject")
}
fn dmarc(s: &str) -> bool {
	matches!(s, "pass" | "fail")
}
fn policy_override(s: &str) -> bool {
	matches!(
		s,
		"forwarded"
			| "sampled_out"
			| "trusted_forwarder"
			| "mailing_list"
			| "local_policy"
			| "other"
	)
}
fn ip(s: &str) -> bool {
	s.parse::<IpAddr>().is_ok()
}
fn dkim(s: &str) -> bool {
	matches!(
		s,
		"none" | "pass" | "fail" | "policy" | "neutral" | "temperror" | "permerror"
	)
}
fn spf_scope(s: &str) -> bool {
	matches!(s, "helo" | "mfrom")
}
fn spf(s: &str) -> bool {
	matches!(
		s,
		"none" | "neutral" | "pass" | "fail" | "softfail" | "temperror" | "permerror"
	)
}
fn free_text(_: &str) -> bool {
	true
}

// DateRangeType: xs:all
const DATE_RANGE: &[Field] = &[
	f("begin", 1, 1, Kind::Integer),
	f("end", 1, 1, Kind::Integer),
];
// ReportMetadataType: xs:sequence
const METADATA: &[Field] = &[
	f("org_name", 1, 1, Kind::Text),
	f("email", 1, 1, Kind::Text),
	f("extra_contact_info", 0, 1, Kind::Text),
	f("report_id", 1, 1, Kind::Text),
	f("date_range", 1, 1, Kind::Complex(DATE_RANGE)),
	f("error", 0, MANY, Kind::Text),
];
// PolicyPublishedType: xs:all
const POLICY: &[Field] = &[
	f("domain", 1, 1, Kind::Text),
	f("adkim", 0, 1, Kind::Alignment),
	f("aspf", 0, 1, Kind::Alignment),
	f("p", 1, 1, Kind::Disposition),
	f("sp", 1, 1, Kind::Disposition),
	f("pct", 1, 1, Kind::Integer),
	f("fo", 1, 1, Kind::Text),
];
// PolicyOverrideReason: xs:all
const REASON: &[Field] = &[
	f("type", 1, 1, Kind::Override),
	f("comment", 0, 1, Kind::Text),
];
// PolicyEvaluatedType: xs:sequence
const EVALUATED: &[Field] = &[
	f("disposition", 1, 1, Kind::Disposition),
	f("dkim", 1, 1, Kind::Dmarc),
	f("spf", 1, 1, Kind::Dmarc),
	f("reason", 0, MANY, Kind::Complex(REASON)),
];
// RowType: xs:all
const ROW: &[Field] = &[
	f("source_ip", 1, 1, Kind::Ip),
	f("count", 1, 1, Kind::Integer),
	f("policy_evaluated", 1, 1, Kind::Complex(EVALUATED)),
];
// IdentifierType: xs:all
const IDENTIFIERS: &[Field] = &[
	f("envelope_to", 0, 1, Kind::Text),
	f("envelope_from", 1, 1, Kind::Text),
	f("header_from", 1, 1, Kind::Text),
];
// DKIMAuthResultType: xs:all
const DKIM_AUTH: &[Field] = &[
	f("domain", 1, 1, Kind::Text),
	f("selector", 0, 1, Kind::Text),
	f("result", 1, 1, Kind::Dkim),
	f("human_result", 0, 1, Kind::Text),
];
// SPFAuthResultType: xs:all
const SPF_AUTH: &[Field] = &[
	f("domain", 1, 1, Kind::Text),
	f("scope", 1, 1, Kind::SpfScope),
	f("result", 1, 1, Kind::Spf),
];
// AuthResultType: xs:sequence
const AUTH: &[Field] = &[
	f("dkim", 0, MANY, Kind::Complex(DKIM_AUTH)),
	f("spf", 1, MANY, Kind::Complex(SPF_AUTH)),
];
// RecordType: xs:sequence
const RECORD: &[Field] = &[
	f("row", 1, 1, Kind::Complex(ROW)),
	f("identifiers", 1, 1, Kind::Complex(IDENTIFIERS)),
	f("auth_results", 1, 1, Kind::Complex(AUTH)),
];
// feedback anonymous complexType: xs:sequence
const ROOT: &[Field] = &[
	f("version", 1, 1, Kind::Decimal),
	f("report_metadata", 1, 1, Kind::Complex(METADATA)),
	f("policy_published", 1, 1, Kind::Complex(POLICY)),
	f("record", 0, MANY, Kind::Complex(RECORD)),
];

fn entity(r: &BytesRef) -> Result<String, String> {
	if let Some(ch) = r.resolve_char_ref().map_err(|e| e.to_string())? {
		return Ok(ch.to_string());
	}
	Ok(match &**r {
		"amp" => "&".into(),
		"lt" => "<".into(),
		"gt" => ">".into(),
		"quot" => "\"".into(),
		"apos" => "'".into(),
		other => return Err(format!("unknown entity {other}")),
	})
}

fn parse(xml: &str) -> Result<Node, String> {
	let mut reader = Reader::from_str(xml);
	let mut stack: Vec<Node> = Vec::new();
	let mut root = None;
	loop {
		match reader.read_event() {
			Ok(Event::Start(e)) => stack.push(Node {
				name: e.name().as_ref().to_string(),
				text: String::new(),
				children: Vec::new(),
			}),
			Ok(Event::Empty(e)) => {
				let node = Node {
					name: e.name().as_ref().to_string(),
					text: String::new(),
					children: Vec::new(),
				};
				if let Some(parent) = stack.last_mut() {
					parent.children.push(node);
				} else if root.replace(node).is_some() {
					return Err("multiple roots".into());
				}
			}
			Ok(Event::Text(e)) => {
				if let Some(node) = stack.last_mut() {
					node.text.push_str(&e);
				}
			}
			Ok(Event::GeneralRef(e)) => {
				if let Some(node) = stack.last_mut() {
					node.text.push_str(&entity(&e)?);
				}
			}
			Ok(Event::CData(e)) => {
				if let Some(node) = stack.last_mut() {
					node.text.push_str(&e);
				}
			}
			Ok(Event::End(_)) => {
				let mut node = stack.pop().ok_or("unexpected close element")?;
				node.text = node.text.trim().to_string();
				if let Some(parent) = stack.last_mut() {
					parent.children.push(node);
				} else if root.replace(node).is_some() {
					return Err("multiple roots".into());
				}
			}
			Ok(Event::Eof) => break,
			Ok(Event::Decl(_) | Event::Comment(_) | Event::DocType(_) | Event::PI(_)) => {}
			Err(e) => return Err(e.to_string()),
			_ => {}
		}
	}
	if !stack.is_empty() {
		return Err("unclosed element".into());
	}
	root.ok_or_else(|| "missing root".into())
}

fn validate_node(node: &Node, path: &str, fields: &[Field], ordered: bool) -> Result<(), String> {
	let mut cursor = 0;
	for field in fields {
		let matching: Vec<_> = node
			.children
			.iter()
			.enumerate()
			.filter(|(_, child)| child.name == field.name)
			.collect();
		if matching.len() < field.min || matching.len() > field.max {
			return Err(format!(
				"{path}/{}: expected {}..{} occurrences, found {}",
				field.name,
				field.min,
				if field.max == MANY {
					"unbounded".to_string()
				} else {
					field.max.to_string()
				},
				matching.len()
			));
		}
		for (index, child) in matching {
			if ordered && index < cursor {
				return Err(format!("{path}/{}: out of sequence", child.name));
			}
			if ordered {
				cursor = index + 1;
			}
			let child_path = format!("{path}/{}", child.name);
			match field.kind {
				Kind::Complex(children) => validate_node(
					child,
					&child_path,
					children,
					matches!(children, _ if std::ptr::eq(children, METADATA) || std::ptr::eq(children, EVALUATED) || std::ptr::eq(children, AUTH) || std::ptr::eq(children, RECORD) || std::ptr::eq(children, ROOT)),
				)?,
				kind => {
					if !child.children.is_empty() {
						return Err(format!("{child_path}: expected text"));
					}
					let ok = match kind {
						Kind::Integer => integer(&child.text),
						Kind::Decimal => decimal(&child.text),
						Kind::Text => free_text(&child.text),
						Kind::Alignment => alignment(&child.text),
						Kind::Disposition => disposition(&child.text),
						Kind::Dmarc => dmarc(&child.text),
						Kind::Override => policy_override(&child.text),
						Kind::Ip => ip(&child.text),
						Kind::Dkim => dkim(&child.text),
						Kind::SpfScope => spf_scope(&child.text),
						Kind::Spf => spf(&child.text),
						Kind::Complex(_) => unreachable!(),
					};
					if !ok {
						return Err(format!("{child_path}: invalid value"));
					}
				}
			}
		}
	}
	for child in &node.children {
		if !fields.iter().any(|field| field.name == child.name) {
			return Err(format!("{path}/{}: unknown element", child.name));
		}
	}
	if ordered {
		let mut expected = Vec::new();
		for field in fields {
			for _ in node
				.children
				.iter()
				.filter(|child| child.name == field.name)
			{
				expected.push(field.name);
			}
		}
		for (child, name) in node.children.iter().zip(expected) {
			if child.name != name {
				return Err(format!("{path}/{}: out of sequence", child.name));
			}
		}
	}
	Ok(())
}

fn validate(xml: &str) -> Result<(), String> {
	let root = parse(xml)?;
	if root.name != "feedback" {
		return Err(format!("{}: expected feedback", root.name));
	}
	validate_node(&root, "feedback", ROOT, true)
}

// Removes the first `<spf>...</spf>` block inside `<auth_results>`.
fn without_spf(xml: &str) -> String {
	let auth = xml.find("<auth_results>").expect("auth_results");
	let start = auth + xml[auth..].find("<spf>").expect("spf");
	let end = start + xml[start..].find("</spf>").expect("closing spf") + "</spf>".len();
	format!("{}{}", &xml[..start], &xml[end..])
}

// Checks that an edit really changed the document, kept it well formed,
// and that the validator rejects it at the expected path.
fn invalid_case(original: &str, edited: &str, path: &str) {
	assert_ne!(edited, original, "edit changed nothing, expected {path}");
	if let Err(e) = parse(edited) {
		panic!("edit broke the XML, expected {path}: {e}");
	}
	let err = validate(edited).unwrap_err();
	assert!(err.contains(path), "expected {path}, got {err}");
}

#[test]
fn generated_reports_match_appendix_c() {
	let one = xml(&[record()]);
	assert_eq!(validate(&one), Ok(()));
	assert_eq!(validate(&xml(&[record(), record()])), Ok(()));
	assert_eq!(
		validate(&xml(&[DeliveryRecord {
			dkim: String::new(),
			dkim_domain: String::new(),
			..record()
		}])),
		Ok(())
	);
	let policy = DeliveryRecord {
		published_policy: "reject".into(),
		published_subdomain_policy: "quarantine".into(),
		pct: 73,
		..record()
	};
	assert_eq!(validate(&xml(&[policy])), Ok(()));
	assert_eq!(
		validate(&xml(&[DeliveryRecord {
			source_ip: "2001:db8::1".into(),
			..record()
		}])),
		Ok(())
	);
	let all_policy = xml(&[record()]).replace(
		"<domain>example.org</domain>\n    <p>",
		"<domain>example.org</domain>\n    <adkim>s</adkim>\n    <aspf>r</aspf>\n    <p>",
	);
	assert_eq!(validate(&all_policy), Ok(()));
	let escaped = xml(&[DeliveryRecord {
		header_from: "a&b.example".into(),
		dkim_domain: "x&y.example".into(),
		..record()
	}]);
	let escaped = escaped.replace(
		"<domain>x&amp;y.example</domain>\n        <result>",
		"<domain>x&amp;y.example</domain>\n        <selector>a&amp;b</selector>\n        <result>",
	);
	assert!(escaped.contains("a&amp;b") && escaped.contains("x&amp;y.example"));
	assert_eq!(validate(&escaped), Ok(()));
	let cases = [
		(one.replace("<report_id>r</report_id>", ""), "feedback/report_metadata/report_id"),
		(one.replace("<count>1</count>", "<count>-</count>"), "feedback/record/row/count"),
		(one.replace("<disposition>none</disposition>", "<disposition>deny</disposition>"), "feedback/record/row/policy_evaluated/disposition"),
		(one.replace("  <record>", "  <policy_published>\n    <domain>example.org</domain><p>none</p><sp>none</sp><pct>100</pct><fo>0</fo>\n  </policy_published>\n  <record>"), "feedback/policy_published"),
		(one.replace("<count>1</count>", "<count>1</count><bogus/>"), "feedback/record/row/bogus"),
		(without_spf(&one), "feedback/record/auth_results/spf"),
		(one.replace("    <report_id>r</report_id>\n    <date_range>", "    <date_range>").replace("    </date_range>\n  </report_metadata>", "    </date_range>\n    <report_id>r</report_id>\n  </report_metadata>"), "feedback/report_metadata/date_range"),
	];
	for (broken, path) in cases {
		invalid_case(&one, &broken, path);
	}
	let override_report = one.replace("        <spf>pass</spf>\n", "        <spf>pass</spf>\n        <reason><type>other</type><comment>manual review</comment></reason>\n");
	assert_eq!(validate(&override_report), Ok(()));
}

#[test]
fn text_keeps_entities_and_char_refs() {
	let node = parse("<a>a&amp;b &#65;</a>").unwrap();
	assert_eq!(node.text, "a&b A");
	assert_eq!(
		parse("<a>x&lt;&gt;&quot;&apos;</a>").unwrap().text,
		"x<>\"'"
	);
	assert_eq!(parse("<a><![CDATA[c&d]]></a>").unwrap().text, "c&d");
	assert!(
		parse("<a>&nope;</a>")
			.unwrap_err()
			.contains("unknown entity nope")
	);
}
