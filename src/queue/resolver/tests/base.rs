//! Choosing the exchangers of a recipient domain from its MX records, and
//! the DNSSEC state of the answer (RFC 7672 section 2.2.1): DANE only for
//! hosts a secure answer named, and a bogus answer is a failure.

use hickory_resolver::proto::dnssec::Proof;

use super::*;

#[test]
fn exchangers_follow_the_records_or_the_implicit_mx() {
	let records = vec![
		(10, "mx1.example.net.".to_string()),
		(20, "mx2.example.net.".to_string()),
	];
	assert_eq!(
		exchangers_from("example.net", records),
		Ok(vec![
			"mx1.example.net".to_string(),
			"mx2.example.net".to_string()
		])
	);
	assert_eq!(
		exchangers_from("example.net", Vec::new()),
		Ok(vec!["example.net".to_string()])
	);
}

#[test]
fn a_null_mx_refuses_mail_at_once() {
	// RFC 7505: a single MX of preference 0 for the root name means the
	// domain accepts no mail; the sender gets 5.1.10 without retries.
	let refused = exchangers_from("nomail.example", vec![(0, ".".to_string())]);
	assert_eq!(
		refused,
		Err(DeliveryError::Permanent(
			"556 5.1.10 nomail.example accepts no mail (null MX)".to_string()
		))
	);
	let verdict = crate::queue::reply::classify_reason(
		match &refused {
			Err(DeliveryError::Permanent(reason)) => reason,
			_ => "",
		},
		true,
	);
	assert_eq!(
		verdict.class,
		crate::queue::reply::FailureClass::InvalidAddress
	);
	assert!(verdict.permanent && verdict.suppress);
}

#[test]
fn a_root_exchange_next_to_real_ones_is_skipped() {
	let records = vec![(0, ".".to_string()), (10, "mx.example.net.".to_string())];
	assert_eq!(
		exchangers_from("example.net", records),
		Ok(vec!["mx.example.net".to_string()])
	);
}

#[test]
fn an_answer_whose_every_record_validated_is_secure() {
	assert_eq!(
		mx_security([Proof::Secure, Proof::Secure]),
		Ok(MxSecurity::Secure)
	);
}

#[test]
fn an_unsigned_or_unanchored_answer_is_insecure() {
	for proofs in [
		vec![Proof::Insecure],
		vec![Proof::Indeterminate],
		vec![Proof::Secure, Proof::Insecure],
		vec![],
	] {
		assert_eq!(
			mx_security(proofs.clone()),
			Ok(MxSecurity::Insecure),
			"{proofs:?}"
		);
	}
}

#[test]
fn a_bogus_record_fails_the_lookup() {
	assert_eq!(
		mx_security([Proof::Secure, Proof::Bogus]),
		Err(crate::spf::DnsFailure::Temporary)
	);
}

#[test]
fn a_secure_denial_and_secure_addresses_make_a_secure_implicit_mx() {
	assert_eq!(
		implicit_mx_security(Proof::Secure, Proof::Secure),
		Ok(MxSecurity::Secure)
	);
}

#[test]
fn an_unsigned_side_makes_an_insecure_implicit_mx() {
	for (denial, address) in [
		(Proof::Insecure, Proof::Secure),
		(Proof::Secure, Proof::Insecure),
		(Proof::Indeterminate, Proof::Secure),
		(Proof::Secure, Proof::Indeterminate),
	] {
		assert_eq!(
			implicit_mx_security(denial, address),
			Ok(MxSecurity::Insecure),
			"{denial:?} {address:?}"
		);
	}
}

#[test]
fn a_bogus_denial_or_address_fails_the_implicit_mx() {
	for (denial, address) in [
		(Proof::Bogus, Proof::Secure),
		(Proof::Secure, Proof::Bogus),
		(Proof::Bogus, Proof::Insecure),
		(Proof::Insecure, Proof::Bogus),
	] {
		assert_eq!(
			implicit_mx_security(denial, address),
			Err(crate::spf::DnsFailure::Temporary),
			"{denial:?} {address:?}"
		);
	}
}

#[test]
fn a_set_of_proofs_is_as_strong_as_its_weakest_record() {
	assert_eq!(summarize([Proof::Secure, Proof::Secure]), Proof::Secure);
	assert_eq!(summarize([Proof::Secure, Proof::Insecure]), Proof::Insecure);
	assert_eq!(summarize([Proof::Insecure, Proof::Bogus]), Proof::Bogus);
	assert_eq!(summarize([Proof::Bogus, Proof::Secure]), Proof::Bogus);
	assert_eq!(summarize([]), Proof::Insecure);
}

/// Open `host`, except that the hosts in `hung` never answer.
fn opener(
	hung: &'static [&'static str],
) -> impl FnMut(&str) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<String>>>> {
	move |host: &str| {
		let host = host.to_string();
		Box::pin(async move {
			if hung.contains(&host.as_str()) {
				std::future::pending::<()>().await;
			}
			Ok(format!("stream to {host}"))
		})
	}
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_times_out_moves_on_to_the_next_exchanger() {
	let hosts = vec!["mx1.example.net".to_string(), "mx2.example.net".to_string()];
	let started = tokio::time::Instant::now();
	let reached = first_reachable("example.net", &hosts, opener(&["mx1.example.net"])).await;
	assert_eq!(
		reached,
		Ok((
			"mx2.example.net".to_string(),
			"stream to mx2.example.net".to_string()
		))
	);
	assert_eq!(started.elapsed(), timeouts::CONNECT);
}

#[tokio::test]
async fn a_refused_connection_names_the_host_and_keeps_the_error_for_the_log() {
	let hosts = vec!["mx1.example.net".to_string()];
	let reached: Result<(String, String), DeliveryError> =
		first_reachable("example.net", &hosts, |_host: &str| async {
			Err::<String, _>(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
		})
		.await;
	assert_eq!(
		reached,
		Err(DeliveryError::Transient(
			"4.4.1 the mail server mx1.example.net could not be reached".into()
		))
	);
}

#[tokio::test(start_paused = true)]
async fn every_exchanger_timing_out_is_a_transient_failure() {
	let hosts = vec!["mx1.example.net".to_string(), "mx2.example.net".to_string()];
	let started = tokio::time::Instant::now();
	let reached = first_reachable(
		"example.net",
		&hosts,
		opener(&["mx1.example.net", "mx2.example.net"]),
	)
	.await;
	assert_eq!(
		reached,
		Err(DeliveryError::Transient(
			"4.4.1 the mail server mx2.example.net could not be reached".into()
		))
	);
	assert_eq!(started.elapsed(), timeouts::CONNECT * 2);
}

fn hosts(names: &[&str]) -> Vec<String> {
	names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn the_next_exchanger_comes_after_the_last_one_tried() {
	let all = hosts(&["mx1.example.net", "mx2.example.net", "mx3.example.net"]);
	assert_eq!(
		candidates("example.net", all.clone(), None, &[]),
		Ok(all.clone())
	);
	assert_eq!(
		candidates(
			"example.net",
			all.clone(),
			None,
			&hosts(&["mx2.example.net"])
		),
		Ok(hosts(&["mx3.example.net"])),
		"mx1 failed to connect before mx2 answered, so it is not tried again"
	);
	assert_eq!(
		candidates(
			"example.net",
			all.clone(),
			None,
			&hosts(&["mx1.example.net", "mx2.example.net"])
		),
		Ok(hosts(&["mx3.example.net"]))
	);
	assert_eq!(
		candidates("example.net", all, None, &hosts(&["mx3.example.net"])),
		Err(DeliveryError::Transient(
			"no further exchanger for example.net".into()
		))
	);
}

#[test]
fn the_next_exchanger_is_still_one_the_policy_permits() {
	let policy = Policy {
		mode: crate::mtasts::Mode::Enforce,
		mx: vec!["mx1.example.net".into(), "mx3.example.net".into()],
		max_age: 86_400,
	};
	let all = hosts(&["mx1.example.net", "mx2.example.net", "mx3.example.net"]);
	assert_eq!(
		candidates(
			"example.net",
			all.clone(),
			Some(&policy),
			&hosts(&["mx1.example.net"])
		),
		Ok(hosts(&["mx3.example.net"]))
	);
	let unlisted = Policy {
		mx: vec!["other.example.org".into()],
		..policy
	};
	assert_eq!(
		candidates("example.net", all, Some(&unlisted), &[]),
		Err(DeliveryError::Transient(
			"4.7.5 the MTA-STS policy of example.net allows none of its mail servers".into()
		))
	);
}

#[test]
fn a_domain_with_many_exchangers_is_tried_on_a_few() {
	let many: Vec<String> = (0..200).map(|n| format!("mx{n}.example.net")).collect();
	let first = candidates("example.net", many.clone(), None, &[]).expect("candidates");
	assert_eq!(first.len(), crate::queue::limits::MAX_EXCHANGERS);
	assert_eq!(
		candidates("example.net", many, None, &first[first.len() - 1..]),
		Err(DeliveryError::Transient(
			"no further exchanger for example.net".into()
		))
	);
}

#[tokio::test(start_paused = true)]
async fn an_exchanger_with_many_addresses_is_tried_on_two_within_the_connect_limit() {
	let addresses: Vec<std::net::SocketAddr> = (1..=50)
		.map(|n| std::net::SocketAddr::from(([192, 0, 2, n], 25)))
		.collect();
	let opened = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
	let seen = opened.clone();
	let started = tokio::time::Instant::now();
	let result: std::io::Result<()> = connect_any(&addresses, move |address| {
		seen.lock().expect("opened").push(address);
		std::future::pending()
	})
	.await;
	let error = result.expect_err("every address hangs");
	assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
	assert_eq!(*opened.lock().expect("opened"), addresses[..2].to_vec());
	assert_eq!(started.elapsed(), timeouts::CONNECT);
}

#[tokio::test(start_paused = true)]
async fn the_second_address_answers_when_the_first_hangs() {
	let addresses = [
		std::net::SocketAddr::from(([192, 0, 2, 1], 25)),
		std::net::SocketAddr::from(([192, 0, 2, 2], 25)),
	];
	let started = tokio::time::Instant::now();
	let reached = connect_any(&addresses, |address| async move {
		if address == addresses[0] {
			std::future::pending::<()>().await;
		}
		Ok(address)
	})
	.await;
	assert_eq!(reached.expect("second address"), addresses[1]);
	assert_eq!(started.elapsed(), timeouts::CONNECT / 2);
}

#[tokio::test]
async fn an_exchanger_on_a_non_global_address_is_never_connected_to() {
	// Address literals stand in for the answers of a lookup, so the test
	// needs no DNS; `localhost` covers a name that resolves to loopback.
	for host in [
		"127.0.0.1",
		"0.0.0.0",
		"10.0.0.5",
		"100.64.0.1",
		"169.254.169.254",
		"192.168.1.1",
		"::",
		"::1",
		"::127.0.0.1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.5",
		"64:ff9b::7f00:1",
		"2002:7f00:1::",
		"fd00::1",
		"fe80::1",
		"ff02::1",
		"localhost",
	] {
		let error = open_exchanger(host).await.expect_err(host);
		assert_eq!(
			error.kind(),
			std::io::ErrorKind::PermissionDenied,
			"{host}: {error}"
		);
	}
}

fn socket_addresses(list: &[&str]) -> Vec<std::net::SocketAddr> {
	list.iter()
		.map(|address| address.parse().expect("socket address"))
		.collect()
}

#[test]
fn a_mixed_answer_keeps_only_the_global_addresses_in_order() {
	let answer = socket_addresses(&[
		"127.0.0.1:25",
		"1.1.1.1:25",
		"[::1]:25",
		"[2606:4700:4700::1111]:25",
		"10.0.0.5:25",
		"[::ffff:1.1.1.1]:25",
		"[64:ff9b::101:101]:25",
	]);
	assert_eq!(
		global_addresses(answer).expect("some are global"),
		socket_addresses(&[
			"1.1.1.1:25",
			"[2606:4700:4700::1111]:25",
			"[::ffff:1.1.1.1]:25",
			"[64:ff9b::101:101]:25",
		])
	);
}

#[test]
fn an_answer_with_no_address_is_not_a_refusal() {
	assert_eq!(
		global_addresses(Vec::new()).expect("nothing to refuse"),
		Vec::new()
	);
}
