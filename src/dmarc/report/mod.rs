//! DMARC aggregate report generation (RFC 7489 §7).

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;

mod email;
mod schema;
pub use email::build_email;
use schema::xml_escape;

/// One per-message DMARC delivery record.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeliveryRecord {
	/// Unix timestamp (seconds) of acceptance.
	pub timestamp: u64,
	/// Sending client IP address.
	pub source_ip: String,
	/// RFC5321.MailFrom domain (envelope from), empty if null sender.
	pub envelope_from: String,
	/// RFC5322.From domain.
	pub header_from: String,
	/// SPF result keyword.
	pub spf: String,
	/// DKIM result keyword; empty string means no DKIM signatures.
	pub dkim: String,
	/// Authenticated identifier domain from the passing DKIM signature, if any.
	pub dkim_domain: String,
	/// DMARC result keyword.
	pub dmarc: String,
	/// Disposition actually applied (none/quarantine/reject).
	pub disposition: String,
	/// Domain whose DMARC record was consulted.
	pub policy_domain: String,
	/// The `p=` value of the record that was evaluated: `none`,
	/// `quarantine` or `reject`. Empty when no record applied.
	pub published_policy: String,
	/// The `sp=` value of that record, or its `p=` value when it carries
	/// no `sp=`. Empty when no record applied, and in records written
	/// before the field existed.
	#[serde(default)]
	pub published_subdomain_policy: String,
	/// The `pct=` value of that record; 100 when no record applied.
	pub pct: u8,
	/// Whether the SPF result aligned with the From domain under that record.
	/// `None` in records written before the field existed: the SPF keyword
	/// then stands for it, as it did.
	#[serde(default)]
	pub spf_aligned: Option<bool>,
	/// Whether a DKIM signature that passed aligned with the From domain.
	/// `None` in records written before the field existed: the DKIM keyword
	/// then stands for it, as it did.
	#[serde(default)]
	pub dkim_aligned: Option<bool>,
	/// Every DKIM signature checked, up to [`MAX_AUTH_SIGNATURES`], with its
	/// result and the domain it signed for. Empty in records written before the
	/// field existed; `dkim` and `dkim_domain` then stand for the one signature.
	#[serde(default)]
	pub dkim_results: Vec<SignatureResult>,
}

/// The most DKIM signatures one record lists in `<auth_results>`.
pub const MAX_AUTH_SIGNATURES: usize = 10;

/// One DKIM signature as the report states it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignatureResult {
	/// The DKIM result keyword of the signature.
	pub result: String,
	/// The `d=` domain the signature was made for.
	pub domain: String,
}

/// The DKIM signatures one record checked, as the keyword and the domain each
/// states. A record without the list states the one signature it kept.
fn signatures_of(rec: &DeliveryRecord) -> Vec<(&'static str, &str)> {
	if rec.dkim_results.is_empty() {
		if rec.dkim_domain.is_empty() {
			Vec::new()
		} else {
			vec![(schema::dkim_result(&rec.dkim), rec.dkim_domain.as_str())]
		}
	} else {
		rec.dkim_results
			.iter()
			.filter(|signature| !signature.domain.is_empty())
			.map(|signature| {
				(
					schema::dkim_result(&signature.result),
					signature.domain.as_str(),
				)
			})
			.collect()
	}
}

/// Build a gzip-compressed aggregate XML report (RFC 7489 Appendix C).
/// `records` is the full set of delivery records for `domain` during the period.
pub fn build_xml(
	org_name: &str,
	org_email: &str,
	report_id: &str,
	period_start: u64,
	period_end: u64,
	domain: &str,
	records: &[DeliveryRecord],
) -> Vec<u8> {
	let xml = generate_xml(
		org_name,
		org_email,
		report_id,
		period_start,
		period_end,
		domain,
		records,
	);
	let mut enc = GzEncoder::new(Vec::new(), Compression::default());
	enc.write_all(xml.as_bytes())
		.expect("in-memory gzip cannot fail");
	enc.finish().expect("in-memory gzip cannot fail")
}

fn generate_xml(
	org_name: &str,
	org_email: &str,
	report_id: &str,
	period_start: u64,
	period_end: u64,
	domain: &str,
	records: &[DeliveryRecord],
) -> String {
	use std::collections::{BTreeSet, HashMap};

	let mut out = String::with_capacity(2048);
	out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n");
	out.push_str("<feedback>\n");
	out.push_str("  <version>1.0</version>\n");

	// Report metadata.
	out.push_str("  <report_metadata>\n");
	out.push_str(&format!(
		"    <org_name>{}</org_name>\n",
		xml_escape(org_name)
	));
	out.push_str(&format!("    <email>{}</email>\n", xml_escape(org_email)));
	out.push_str(&format!(
		"    <report_id>{}</report_id>\n",
		xml_escape(report_id)
	));
	out.push_str("    <date_range>\n");
	out.push_str(&format!("      <begin>{period_start}</begin>\n"));
	out.push_str(&format!("      <end>{period_end}</end>\n"));
	out.push_str("    </date_range>\n");
	out.push_str("  </report_metadata>\n");

	// Published policy, as the evaluated record stated it. The first
	// record that carries one is quoted: a message no record applied to
	// says nothing about a published policy. When no message of the
	// period had one, RFC 7489's defaults stand (`p=none`, `pct=100`).
	let (policy, subdomain_policy, pct) = records
		.iter()
		.find(|record| !record.published_policy.is_empty())
		.map(|record| {
			let policy = record.published_policy.as_str();
			let subdomain_policy = match record.published_subdomain_policy.as_str() {
				"" => policy,
				subdomain_policy => subdomain_policy,
			};
			(policy, subdomain_policy, record.pct)
		})
		.unwrap_or(("none", "none", 100));
	let (policy, subdomain_policy) = (
		schema::disposition(policy),
		schema::disposition(subdomain_policy),
	);
	let pct = schema::pct(pct);
	out.push_str("  <policy_published>\n");
	out.push_str(&format!("    <domain>{}</domain>\n", xml_escape(domain)));
	out.push_str(&format!("    <p>{policy}</p>\n"));
	out.push_str(&format!("    <sp>{subdomain_policy}</sp>\n"));
	out.push_str(&format!("    <pct>{pct}</pct>\n"));
	out.push_str("    <fo>0</fo>\n");
	out.push_str("  </policy_published>\n");

	// Aggregate: group by (source_ip, disposition, spf, dkim, alignment), each
	// result already held to the schema's enumeration.
	type RowKey = (String, &'static str, &'static str, &'static str, bool, bool);
	type Signatures<'a> = BTreeSet<(&'static str, &'a str)>;
	// Each row keeps the first record it counts, and the signatures of all of
	// them: a row states what every record it counts checked.
	let mut rows: HashMap<RowKey, (u64, &DeliveryRecord, Signatures<'_>)> = HashMap::new();
	for rec in records {
		let key = (
			rec.source_ip.clone(),
			schema::disposition(&rec.disposition),
			schema::spf_result(&rec.spf),
			schema::dkim_result(&rec.dkim),
			rec.spf_aligned
				.unwrap_or(schema::spf_result(&rec.spf) == "pass"),
			rec.dkim_aligned
				.unwrap_or(schema::dkim_result(&rec.dkim) == "pass"),
		);
		let (count, _, signatures) = rows.entry(key).or_insert_with(|| (0, rec, BTreeSet::new()));
		*count += 1;
		signatures.extend(signatures_of(rec));
	}

	let mut sorted_rows: Vec<_> = rows.into_iter().collect();
	sorted_rows.sort_by_key(|(k, _)| k.clone());

	for (
		(source_ip, disposition, spf, _dkim, spf_aligned, dkim_aligned),
		(count, rec, signatures),
	) in &sorted_rows
	{
		// `<policy_evaluated>` states whether each identifier aligned.
		let (eval_dkim, eval_spf) = (
			schema::evaluated(*dkim_aligned),
			schema::evaluated(*spf_aligned),
		);
		out.push_str("  <record>\n");
		out.push_str("    <row>\n");
		out.push_str(&format!(
			"      <source_ip>{}</source_ip>\n",
			xml_escape(source_ip)
		));
		out.push_str(&format!("      <count>{count}</count>\n"));
		out.push_str("      <policy_evaluated>\n");
		out.push_str(&format!(
			"        <disposition>{disposition}</disposition>\n"
		));
		out.push_str(&format!("        <dkim>{eval_dkim}</dkim>\n"));
		out.push_str(&format!("        <spf>{eval_spf}</spf>\n"));
		out.push_str("      </policy_evaluated>\n");
		out.push_str("    </row>\n");
		out.push_str("    <identifiers>\n");
		out.push_str(&format!(
			"      <header_from>{}</header_from>\n",
			xml_escape(&rec.header_from)
		));
		if !rec.envelope_from.is_empty() {
			out.push_str(&format!(
				"      <envelope_from>{}</envelope_from>\n",
				xml_escape(&rec.envelope_from)
			));
		}
		out.push_str("    </identifiers>\n");
		out.push_str("    <auth_results>\n");
		for &(result, domain) in signatures {
			out.push_str("      <dkim>\n");
			out.push_str(&format!(
				"        <domain>{}</domain>\n",
				xml_escape(domain)
			));
			out.push_str(&format!("        <result>{result}</result>\n"));
			out.push_str("      </dkim>\n");
		}
		out.push_str("      <spf>\n");
		let spf_domain = if rec.envelope_from.is_empty() {
			domain
		} else {
			&rec.envelope_from
		};
		out.push_str(&format!(
			"        <domain>{}</domain>\n",
			xml_escape(spf_domain)
		));
		out.push_str("        <scope>mfrom</scope>\n");
		out.push_str(&format!("        <result>{spf}</result>\n"));
		out.push_str("      </spf>\n");
		out.push_str("    </auth_results>\n");
		out.push_str("  </record>\n");
	}

	out.push_str("</feedback>\n");
	out
}

#[cfg(test)]
mod tests;
