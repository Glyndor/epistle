use super::*;

#[test]
fn parses_mailto_record() {
	let record = parse("v=TLSRPTv1; rua=mailto:tlsrpt@example.com")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, vec!["mailto:tlsrpt@example.com"]);
}

#[test]
fn parses_https_record() {
	let record = parse("v=TLSRPTv1; rua=https://reports.example.com/tlsrpt")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, vec!["https://reports.example.com/tlsrpt"]);
}

#[test]
fn parses_multiple_uris() {
	let record = parse("v=TLSRPTv1; rua=mailto:a@example.com,https://r.example.net/r")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(
		record.rua,
		vec!["mailto:a@example.com", "https://r.example.net/r"]
	);
}

#[test]
fn drops_unsupported_schemes() {
	let record = parse("v=TLSRPTv1; rua=ftp://example.com/r,mailto:ok@example.com")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, vec!["mailto:ok@example.com"]);
}

#[test]
fn ignores_unknown_tags() {
	let record = parse("v=TLSRPTv1; rua=mailto:a@example.com; foo=bar")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, vec!["mailto:a@example.com"]);
}

#[test]
fn scheme_match_is_case_insensitive() {
	let record = parse("v=TLSRPTv1; rua=MAILTO:Ops@Example.Com")
		.expect("is tlsrpt")
		.expect("valid");
	// Original casing is preserved; only scheme detection is folded.
	assert_eq!(record.rua, vec!["MAILTO:Ops@Example.Com"]);
}

#[test]
fn non_tlsrpt_text_is_none() {
	assert!(parse("v=DMARC1; p=none").is_none());
	assert!(parse("v=spf1 -all").is_none());
	assert!(parse("random text").is_none());
}

#[test]
fn version_must_be_first() {
	assert!(parse("rua=mailto:a@example.com; v=TLSRPTv1").is_none());
}

#[test]
fn missing_rua_is_error() {
	assert_eq!(parse("v=TLSRPTv1"), Some(Err(())));
}

#[test]
fn rua_with_only_unsupported_schemes_is_error() {
	assert_eq!(parse("v=TLSRPTv1; rua=ftp://example.com/r"), Some(Err(())));
}

#[test]
fn malformed_tag_without_equals_is_error() {
	assert_eq!(parse("v=TLSRPTv1; rua"), Some(Err(())));
}

#[test]
fn trailing_semicolon_is_tolerated() {
	let record = parse("v=TLSRPTv1; rua=mailto:a@example.com;")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, vec!["mailto:a@example.com"]);
}

#[test]
fn keeps_at_most_five_report_uris_in_the_order_of_the_record() {
	let uris: Vec<String> = (0..50)
		.map(|n| format!("mailto:r{n}@example.com"))
		.collect();
	let record = parse(&format!("v=TLSRPTv1; rua={}", uris.join(",")))
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua, uris[..5].to_vec());
}

#[test]
fn a_repeated_report_uri_is_kept_once_whatever_the_case_of_its_scheme_and_host() {
	let record = parse(
		"v=TLSRPTv1; rua=mailto:a@example.com, MAILTO:a@EXAMPLE.COM ,https://r.example.net/r,HTTPS://R.Example.NET/r,mailto:a@example.com",
	)
	.expect("is tlsrpt")
	.expect("valid");
	assert_eq!(
		record.rua,
		vec!["mailto:a@example.com", "https://r.example.net/r"]
	);
}

#[test]
fn https_uris_that_differ_only_in_path_case_are_both_kept() {
	let record = parse("v=TLSRPTv1; rua=https://r.example.net/Ingest,https://r.example.net/ingest")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(
		record.rua,
		vec![
			"https://r.example.net/Ingest",
			"https://r.example.net/ingest"
		]
	);
}

#[test]
fn https_uris_that_differ_only_in_query_case_are_both_kept() {
	let record = parse("v=TLSRPTv1; rua=https://r.example.net/r?k=V,https://r.example.net/r?k=v")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(record.rua.len(), 2);
}

#[test]
fn https_uris_that_differ_only_in_userinfo_case_are_both_kept() {
	let record = parse("v=TLSRPTv1; rua=https://Ops@r.example.net/r,https://ops@r.example.net/r")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(
		record.rua,
		vec!["https://Ops@r.example.net/r", "https://ops@r.example.net/r"]
	);
}

#[test]
fn mailto_addresses_that_differ_only_in_local_part_case_are_both_kept() {
	let record = parse("v=TLSRPTv1; rua=mailto:Ops@example.com,mailto:ops@example.com")
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(
		record.rua,
		vec!["mailto:Ops@example.com", "mailto:ops@example.com"]
	);
}

#[test]
fn repeats_do_not_use_up_the_five_report_uris() {
	let mut uris = vec!["mailto:a@example.com".to_string(); 10];
	uris.extend((0..5).map(|n| format!("mailto:r{n}@example.com")));
	let record = parse(&format!("v=TLSRPTv1; rua={}", uris.join(",")))
		.expect("is tlsrpt")
		.expect("valid");
	assert_eq!(
		record.rua,
		vec![
			"mailto:a@example.com",
			"mailto:r0@example.com",
			"mailto:r1@example.com",
			"mailto:r2@example.com",
			"mailto:r3@example.com",
		]
	);
}
