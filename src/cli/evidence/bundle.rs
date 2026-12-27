//! `epistle evidence export` and `epistle evidence check`.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use serde_json::json;

use crate::cli::term::sanitize;
use crate::evidence::bundle::{self, BundleError, Selector};
use crate::evidence::record::hash_from_hex;
use crate::evidence::tsa::settings::DEFAULT_TSA_ANCHOR;
use crate::storage::MessageCrypto;

/// The anchors a check trusts: the default authority's and `extra`.
pub(super) fn anchors(extra: &[String]) -> Result<Vec<[u8; 32]>, String> {
	let mut anchors: Vec<[u8; 32]> = hash_from_hex(DEFAULT_TSA_ANCHOR).into_iter().collect();
	for anchor in extra {
		anchors.push(
			hash_from_hex(anchor)
				.ok_or_else(|| format!("{:?} is not a hex SHA-256", sanitize(anchor)))?,
		);
	}
	Ok(anchors)
}

/// The ids of the evidence keys the operator named: each is a key id, or a
/// file holding the public key (PEM) or its id.
pub(super) fn evidence_keys(given: &[String]) -> Result<Vec<String>, String> {
	given.iter().map(|value| evidence_key(value)).collect()
}

fn evidence_key(value: &str) -> Result<String, String> {
	let value = value.trim();
	// `KEY@YYYY-MM-DD`: the day an older key's period ended.
	let (target, period) = match value.rsplit_once('@') {
		Some((target, day)) if crate::evidence::day::Day::parse(day).is_some() => {
			(target, format!("@{day}"))
		}
		_ => (value, String::new()),
	};
	if hash_from_hex(target).is_some() {
		return Ok(format!("{target}{period}"));
	}
	let bytes = crate::evidence::checkpoint::read_bounded(Path::new(target), 64 * 1024)
		.ok()
		.flatten()
		.ok_or_else(|| {
			format!(
				"{:?} is neither a key id (64 hex digits) nor a readable file",
				sanitize(value)
			)
		})?;
	let text = String::from_utf8(bytes).map_err(|_| "the key file is not text".to_string())?;
	if let Some(public) = crate::evidence::key::parse_public_pem(&text) {
		return Ok(format!("{}{period}", crate::evidence::key::key_id(&public)));
	}
	match text.trim() {
		id if hash_from_hex(id).is_some() => Ok(format!("{id}{period}")),
		_ => Err(format!(
			"{:?} holds neither a PEM public key nor a key id",
			sanitize(value)
		)),
	}
}

/// Check the bundle in `dir`.
pub(super) fn check(
	dir: &Path,
	keys: &[String],
	expected: &bundle::Expectation,
	(extra, require_delivered): (&[String], bool),
	as_json: bool,
	out: &mut impl Write,
) -> ExitCode {
	let anchors = match anchors(extra) {
		Ok(anchors) => anchors,
		Err(why) => return crate::cli::exit::refused(why),
	};
	let keys = match evidence_keys(keys) {
		Ok(keys) => keys,
		Err(why) => return crate::cli::exit::refused(why),
	};
	let report = match bundle::check_expecting(dir, &anchors, &keys, expected) {
		Ok(report) => report,
		Err(error) => return failed(&error),
	};
	let passed = report.passed();
	let delivered = report
		.delivery
		.is_some_and(|delivery| delivery.all_delivered());
	let code = match passed && (delivered || !require_delivered) {
		true => ExitCode::SUCCESS,
		false => ExitCode::FAILURE,
	};
	if as_json {
		let findings: Vec<_> = report
			.findings
			.iter()
			.map(|finding| {
				json!({
					"check": sanitize(&finding.name),
					"ok": finding.result.is_ok(),
					"detail": finding.result.as_ref().err().map(|why| sanitize(why)),
				})
			})
			.collect();
		let delivery = report.delivery.map(|delivery| {
			json!({
				"delivered": delivery.delivered,
				"bounced": delivery.bounced,
				"expired": delivery.expired,
				"suppressed": delivery.suppressed,
				"abandoned": delivery.abandoned,
				"canceled": delivery.canceled,
				"records_left_out": delivery.records_left_out,
				"every_record_of_the_days_is_here": delivery.records_left_out == 0,
			})
		});
		let printed = super::json(
			out,
			&json!({
				"passed": passed,
				"all_delivered": delivered,
				"delivery": delivery,
				"findings": findings,
				"notes": report.notes.iter().map(|note| sanitize(note)).collect::<Vec<_>>(),
			}),
		);
		return if printed == ExitCode::SUCCESS {
			code
		} else {
			printed
		};
	}
	for finding in &report.findings {
		let _ = match &finding.result {
			Ok(()) => writeln!(out, "ok    {}", sanitize(&finding.name)),
			Err(why) => writeln!(out, "FAIL  {}: {}", sanitize(&finding.name), sanitize(why)),
		};
	}
	for note in &report.notes {
		let _ = writeln!(out, "note  {}", sanitize(note));
	}
	let _ = match (passed, report.delivery) {
		(false, _) => writeln!(out, "the bundle does NOT verify"),
		(true, Some(delivery)) if delivery.all_delivered() && delivery.records_left_out == 0 => {
			writeln!(
				out,
				"the bundle verifies, and every recipient it covers was delivered"
			)
		}
		(true, Some(delivery)) if delivery.all_delivered() => writeln!(
			out,
			"the bundle verifies, and every recipient it covers was delivered in the records shown; \
			 an outcome after them cannot be ruled out"
		),
		(true, Some(delivery)) => writeln!(
			out,
			"the bundle verifies, but it does NOT show that every recipient it covers was delivered ({})",
			delivery.words()
		),
		(true, None) => writeln!(out, "the bundle verifies"),
	};
	code
}

/// Export what `selector` names into `dir`.
pub(super) fn export(
	root: &Path,
	crypto: &MessageCrypto,
	selector: &Selector,
	dir: &Path,
	(as_json, allow_unsealed): (bool, bool),
	now: u64,
	out: &mut impl Write,
) -> ExitCode {
	let done = match bundle::export(root, crypto, selector, dir, now) {
		Ok(done) => done,
		Err(error) => return failed(&error),
	};
	let unsealed: Vec<String> = done.unsealed.iter().map(|day| day.name()).collect();
	let expired: Vec<String> = done.expired.iter().map(ToString::to_string).collect();
	let code = match unsealed.is_empty() || allow_unsealed {
		true => ExitCode::SUCCESS,
		false => ExitCode::FAILURE,
	};
	// A delegated run wrote into a staged copy of the directory; the
	// operator is told the path they asked for.
	let shown_dir = crate::cli::staging::shown(&dir.display().to_string());
	if as_json {
		let messages: Vec<String> = done.messages.iter().map(ToString::to_string).collect();
		let printed = super::json(
			out,
			&json!({
				"bundle": shown_dir,
				"messages": messages,
				"records": done.records,
				"unsealed": unsealed,
				"expired": expired,
			}),
		);
		return match printed == ExitCode::SUCCESS {
			true => code,
			false => printed,
		};
	}
	let _ = writeln!(
		out,
		"exported {} records of {} messages to {}",
		done.records,
		done.messages.len(),
		sanitize(&shown_dir)
	);
	if !unsealed.is_empty() {
		let _ = writeln!(
			out,
			"not included, not sealed yet: {}; export again after the day is sealed and stamped (or --allow-unsealed to keep this bundle)",
			unsealed.join(", ")
		);
	}
	if !expired.is_empty() {
		let _ = writeln!(
			out,
			"left out, their retention has passed (the records are kept): {}",
			expired.join(", ")
		);
	}
	let _ = writeln!(
		out,
		"check it with: epistle evidence check <bundle> (see its README.md)"
	);
	code
}

fn failed(error: &BundleError) -> ExitCode {
	match error {
		BundleError::Refused(why) => crate::cli::exit::refused(sanitize(why)),
		BundleError::Io(error) => {
			crate::cli::style::error(format_args!("evidence bundle: {}", error.kind()));
			ExitCode::FAILURE
		}
	}
}
