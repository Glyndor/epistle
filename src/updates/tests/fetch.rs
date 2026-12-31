use super::*;
use crate::updates::fetch::{Failure, follows};

#[tokio::test]
async fn a_check_records_the_index_and_says_only_who_asks() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let published = sample(10, &[("9.0.0", 5, false)]);
	let server = Server::start(signer.publish(&published));
	let source = Source::local(&server.url, signer.key());
	let found = check(dir.path(), &source, 1_000).await.expect("checked");
	assert_eq!(found.index, Some(published));
	assert_eq!(found.checked_at, Some(1_000));
	assert_eq!(state::load(dir.path()).expect("state"), found);
	let requests = server.requests();
	assert_eq!(requests.len(), 2);
	for head in requests {
		let head = head.to_ascii_lowercase();
		assert!(head.starts_with("get /releases.json"), "{head}");
		assert!(head.contains("\r\nuser-agent: epistle\r\n"), "{head}");
		for sent in ["cookie:", "referer:", "authorization:"] {
			assert!(!head.contains(sent), "{head}");
		}
	}
}

#[tokio::test]
async fn a_replayed_or_rolled_back_index_leaves_the_previous_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let current = sample(20, &[("2.0.0", 5, false)]);
	let server = Server::start(signer.publish(&current));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	for older in [
		sample(19, &[("2.0.0", 5, false)]),
		sample(30, &[("1.9.0", 4, false)]),
	] {
		server.serve(signer.publish(&older));
		let refused = check(dir.path(), &source, 2_000).await;
		assert!(
			matches!(refused, Err(Failure::Rejected(Rejected::Replay))),
			"{refused:?}"
		);
		let kept = state::load(dir.path()).expect("state");
		assert_eq!(kept.index, Some(current.clone()));
		assert_eq!(kept.checked_at, Some(1_000));
		assert_eq!(kept.failing_since, Some(2_000));
	}
}

#[tokio::test]
async fn a_bad_signature_or_an_oversized_answer_leaves_the_previous_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let current = sample(20, &[("2.0.0", 5, false)]);
	let server = Server::start(signer.publish(&current));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	server.serve(Signer::new().publish(&sample(30, &[("3.0.0", 6, false)])));
	let forged = check(dir.path(), &source, 2_000).await;
	assert!(
		matches!(forged, Err(Failure::Rejected(Rejected::Signature))),
		"{forged:?}"
	);
	server.serve(vec![(
		"/releases.json".to_string(),
		vec![b' '; MAX_BODY + 1],
	)]);
	let large = check(dir.path(), &source, 3_000).await;
	assert!(
		matches!(large, Err(Failure::Rejected(Rejected::TooLarge))),
		"{large:?}"
	);
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.index, Some(current));
	assert_eq!(kept.failing_since, Some(2_000));
}

#[tokio::test]
async fn an_unreadable_address_starts_the_failing_clock_and_a_success_stops_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let server = Server::start(Vec::new());
	let source = Source::local(&server.url, signer.key());
	for now in [1_000, 2_000] {
		let missing = check(dir.path(), &source, now).await;
		assert!(
			matches!(missing, Err(Failure::Unreachable(_))),
			"{missing:?}"
		);
	}
	let failing = state::load(dir.path()).expect("state");
	assert_eq!(failing.failing_since, Some(1_000));
	assert_eq!(failing.checked_at, None);
	server.serve(signer.publish(&sample(10, &[("9.0.0", 5, false)])));
	let found = check(dir.path(), &source, 3_000).await.expect("checked");
	assert_eq!(found.failing_since, None);
}

#[test]
fn a_redirect_is_followed_only_to_a_public_https_address() {
	let url = |text: &str| reqwest::Url::parse(text).expect(text);
	assert!(follows(
		&url("https://downloads.example.org/releases.json"),
		false
	));
	for refused in [
		"http://downloads.example.org/releases.json",
		"https://127.0.0.1/releases.json",
		"https://169.254.169.254/latest",
		"https://[::1]/releases.json",
		"https://10.0.0.1/releases.json",
	] {
		assert!(!follows(&url(refused), false), "{refused}");
	}
}

#[tokio::test]
async fn a_same_second_index_with_fewer_releases_leaves_the_previous_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let longer = sample(20, &[("1.9.0", 4, false), ("2.0.0", 5, false)]);
	let server = Server::start(signer.publish(&longer));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	server.serve(signer.publish(&sample(20, &[("2.0.0", 5, false)])));
	let shorter = check(dir.path(), &source, 2_000).await;
	assert!(
		matches!(shorter, Err(Failure::Rejected(Rejected::Replay))),
		"{shorter:?}"
	);
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.index, Some(longer));
	assert_eq!(kept.checked_at, Some(1_000));
}

/// A server that takes one request, says so, and answers it with `head` once
/// it is released.
fn held_server(
	head: String,
) -> (
	String,
	tokio::sync::oneshot::Receiver<()>,
	std::sync::mpsc::Sender<()>,
) {
	let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	let address = listener.local_addr().expect("address");
	let url = format!("http://{address}/releases.json");
	let (asked, accepted) = tokio::sync::oneshot::channel();
	let (release, released) = std::sync::mpsc::channel();
	std::thread::spawn(move || {
		let (mut stream, _) = listener.accept().expect("accept");
		let mut request = [0u8; 4096];
		let _ = std::io::Read::read(&mut stream, &mut request);
		let _ = asked.send(());
		let _ = released.recv();
		let _ = std::io::Write::write_all(
			&mut stream,
			format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
		);
	});
	(url, accepted, release)
}

#[tokio::test]
async fn a_failure_that_ends_after_another_success_does_not_start_the_failing_clock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let published = sample(10, &[("9.0.0", 5, false)]);
	let server = Server::start(signer.publish(&published));
	let (url, accepted, release) = held_server("404 Not Found".to_string());
	let slow = Source::local(&url, signer.key());
	let fast = Source::local(&server.url, signer.key());
	let (failed, succeeded) = tokio::join!(check(dir.path(), &slow, 1_000), async {
		accepted.await.expect("asked");
		let found = check(dir.path(), &fast, 2_000).await;
		release.send(()).expect("release");
		found
	});
	assert!(matches!(failed, Err(Failure::Unreachable(_))), "{failed:?}");
	succeeded.expect("checked");
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.failing_since, None);
	assert_eq!(kept.checked_at, Some(2_000));
	assert_eq!(kept.index, Some(published));
}

#[tokio::test]
async fn a_same_second_success_prevents_an_overlapping_failure_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let published = sample(10, &[("9.0.0", 5, false)]);
	let server = Server::start(signer.publish(&published));
	let (url, accepted, release) = held_server("404 Not Found".to_string());
	let slow = Source::local(&url, signer.key());
	let fast = Source::local(&server.url, signer.key());
	check(dir.path(), &fast, 1_000).await.expect("seed");
	let (failed, succeeded) = tokio::join!(check(dir.path(), &slow, 1_000), async {
		accepted.await.expect("asked");
		let found = check(dir.path(), &fast, 1_000).await;
		release.send(()).expect("release");
		found
	});
	assert!(matches!(failed, Err(Failure::Unreachable(_))), "{failed:?}");
	succeeded.expect("checked");
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.failing_since, None);
	assert_eq!(kept.checked_at, Some(1_000));
	assert_eq!(kept.index, Some(published));
}

#[tokio::test]
async fn a_same_second_index_with_another_content_leaves_the_previous_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let current = sample(20, &[("2.0.0", 5, true)]);
	let server = Server::start(signer.publish(&current));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	check(dir.path(), &source, 1_500).await.expect("same index");
	server.serve(signer.publish(&sample(20, &[("2.0.0", 5, false)])));
	let other = check(dir.path(), &source, 2_000).await;
	assert!(
		matches!(other, Err(Failure::Rejected(Rejected::Replay))),
		"{other:?}"
	);
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.index, Some(current));
	assert_eq!(kept.checked_at, Some(1_500));
}

#[tokio::test]
async fn a_redirect_to_a_name_with_only_private_addresses_is_not_connected_to() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let current = sample(20, &[("2.0.0", 5, false)]);
	let server = Server::start(signer.publish(&current));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
	target.set_nonblocking(true).expect("nonblocking");
	let port = target.local_addr().expect("address").port();
	let (url, _accepted, release) = held_server(format!(
		"302 Found\r\nLocation: https://localhost:{port}/releases.json"
	));
	release.send(()).expect("release");
	let guarded = Source::guarded(&url, signer.key());
	let refused = check(dir.path(), &guarded, 2_000).await;
	assert!(
		matches!(refused, Err(Failure::Unreachable(_))),
		"{refused:?}"
	);
	let connected = target.accept().map(|_| ()).map_err(|error| error.kind());
	assert_eq!(connected, Err(std::io::ErrorKind::WouldBlock));
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.index, Some(current));
}

#[tokio::test]
async fn a_signature_of_65_bytes_is_too_large() {
	let dir = tempfile::tempdir().expect("tempdir");
	let signer = Signer::new();
	let current = sample(20, &[("2.0.0", 5, false)]);
	let server = Server::start(signer.publish(&current));
	let source = Source::local(&server.url, signer.key());
	check(dir.path(), &source, 1_000).await.expect("first");
	let mut files = signer.publish(&sample(30, &[("3.0.0", 6, false)]));
	files[1].1.push(0);
	assert_eq!(files[1].1.len(), 65);
	server.serve(files);
	let large = check(dir.path(), &source, 2_000).await;
	assert!(
		matches!(large, Err(Failure::Rejected(Rejected::TooLarge))),
		"{large:?}"
	);
	let kept = state::load(dir.path()).expect("state");
	assert_eq!(kept.index, Some(current));
}

#[test]
fn a_state_file_over_the_limit_is_refused_rather_than_cut() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("updates.json");
	let mut text = String::from("{\"checked_at\":1000}");
	text.push_str(&" ".repeat(1024 * 1024 - text.len()));
	std::fs::write(&path, &text).expect("write");
	let kept = state::load(dir.path()).expect("at the limit");
	assert_eq!(kept.checked_at, Some(1_000));
	text.push(' ');
	std::fs::write(&path, &text).expect("write");
	let refused = state::load(dir.path()).map_err(|error| error.kind());
	assert_eq!(refused, Err(std::io::ErrorKind::InvalidData));
}

/// The limit is for the whole answer: a server that keeps sending, one byte a
/// second, is cut all the same. The clock of the test is paused.
#[tokio::test(start_paused = true)]
async fn an_answer_that_drips_is_cut_at_the_limit() {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
		.await
		.expect("bind");
	let address = listener.local_addr().expect("address");
	let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
	let counter = sent.clone();
	let server = tokio::spawn(async move {
		let (mut stream, _) = listener.accept().await.expect("accept");
		let mut request = [0u8; 4096];
		let _ = stream.read(&mut request).await;
		let head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
		stream.write_all(head).await.expect("head");
		loop {
			tokio::time::sleep(std::time::Duration::from_secs(1)).await;
			if stream.write_all(b" ").await.is_err() {
				break;
			}
			counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		}
	});
	let url = format!("http://{address}/releases.json");
	let source = Source::local(&url, Signer::new().key());
	let started = tokio::time::Instant::now();
	let failure = source.fetch().await.expect_err("cut");
	let took = started.elapsed().as_secs();
	server.abort();
	assert!(matches!(failure, Failure::Unreachable(_)), "{failure}");
	assert_eq!(took, 10);
	let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
	assert!(sent >= 9, "only {sent} bytes before the cut");
}
