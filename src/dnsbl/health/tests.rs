//! The verdicts of a probe, the pause and resume thresholds, and what a
//! restart keeps.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::Mutex;

use super::*;
use crate::dnsbl::{Dnsbl, DnsblOutcome};
use crate::spf::{DnsFailure, DnsLookup};

type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, DnsFailure>> + Send + 'a>>;

/// A resolver with scripted answers that remembers what it was asked. A name
/// it does not know has no address.
#[derive(Default)]
struct Dns {
	answers: HashMap<String, Result<&'static str, ()>>,
	asked: Mutex<Vec<String>>,
}

impl Dns {
	fn answering(answers: &[(&str, Result<&'static str, ()>)]) -> Self {
		Dns {
			answers: answers
				.iter()
				.map(|(name, answer)| (name.to_string(), *answer))
				.collect(),
			asked: Mutex::new(Vec::new()),
		}
	}
}

impl DnsLookup for Dns {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
	fn addresses(&self, name: &str) -> Fut<'_, Vec<IpAddr>> {
		self.asked.lock().expect("lock").push(name.to_string());
		let answer = self.answers.get(name).copied();
		Box::pin(async move {
			match answer {
				Some(Ok(address)) => Ok(vec![address.parse().expect("ip")]),
				Some(Err(())) => Err(DnsFailure::Temporary),
				None => Ok(Vec::new()),
			}
		})
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(async { Ok(Vec::new()) })
	}
}

async fn verdict_of(test: Test, answers: &[(&str, Result<&'static str, ()>)]) -> Verdict {
	probe("bl.example", test, &Dns::answering(answers))
		.await
		.verdict
}

#[tokio::test]
async fn each_answer_to_the_test_entries_has_its_state() {
	const LISTED: &str = "2.0.0.127.bl.example";
	const UNLISTED: &str = "1.0.0.127.bl.example";
	let good = Ok("127.0.0.2");
	assert_eq!(verdict_of(Test::Ip, &[(LISTED, good)]).await, Verdict::Ok);
	assert_eq!(
		verdict_of(Test::Ip, &[(LISTED, good), (UNLISTED, good)]).await,
		Verdict::ListsEverything
	);
	assert_eq!(verdict_of(Test::Ip, &[]).await, Verdict::NotListing);
	assert_eq!(
		verdict_of(Test::Ip, &[(LISTED, Ok("127.255.255.254"))]).await,
		Verdict::Refused
	);
	assert_eq!(
		verdict_of(Test::Ip, &[(LISTED, Err(()))]).await,
		Verdict::Unreachable
	);
	assert_eq!(
		verdict_of(Test::Name, &[("test.bl.example", good)]).await,
		Verdict::Ok
	);
	assert_eq!(
		verdict_of(
			Test::Name,
			&[("test.bl.example", good), ("invalid.bl.example", good)]
		)
		.await,
		Verdict::ListsEverything
	);
	assert_eq!(
		verdict_of(Test::Name, &[("test.bl.example", Err(()))]).await,
		Verdict::Unreachable
	);
	assert_eq!(verdict_of(Test::Name, &[]).await, Verdict::NotListing);
}

#[test]
fn a_malformed_state_file_is_refused_without_repeating_its_content() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(path(dir.path()), "secretkey.zen.dq.spamhaus.net").expect("write");
	let error = load(dir.path()).expect_err("it does not parse");
	assert!(!error.contains("secretkey"), "{error}");
}

fn target(zone: &str) -> Target {
	Target {
		zone: zone.into(),
		test: Test::Ip,
	}
}

/// One round of `a.example` with `verdict` next to a healthy `b.example`.
fn round(state: &mut State, verdict: Verdict) -> Vec<Change> {
	state.apply(
		&[
			(target("a.example"), verdict),
			(target("b.example"), Verdict::Ok),
		],
		true,
		1,
	)
}

fn paused(state: &State) -> bool {
	state
		.paused()
		.contains(&(Test::Ip, "a.example".to_string()))
}

#[test]
fn a_list_that_lists_everything_is_paused_at_once() {
	let mut state = State::default();
	let changes = round(&mut state, Verdict::ListsEverything);
	assert_eq!(changes.len(), 1);
	assert!(changes[0].paused);
	assert!(paused(&state));
}

#[test]
fn a_refusing_or_silent_list_is_paused_after_three_probes_in_a_row() {
	for verdict in [Verdict::Refused, Verdict::NotListing] {
		let mut state = State::default();
		round(&mut state, verdict);
		round(&mut state, verdict);
		round(&mut state, Verdict::Unreachable);
		round(&mut state, verdict);
		round(&mut state, verdict);
		assert!(!paused(&state), "the row was broken");
		assert_eq!(round(&mut state, verdict).len(), 1);
		assert!(paused(&state));
	}
}

#[test]
fn an_unreachable_list_is_never_paused() {
	let mut state = State::default();
	for _ in 0..10 {
		assert!(round(&mut state, Verdict::Unreachable).is_empty());
	}
	assert!(!paused(&state));
}

#[test]
fn a_paused_list_comes_back_after_two_good_probes_in_a_row() {
	let mut state = State::default();
	round(&mut state, Verdict::ListsEverything);
	assert!(round(&mut state, Verdict::Ok).is_empty());
	round(&mut state, Verdict::Unreachable);
	assert!(round(&mut state, Verdict::Ok).is_empty());
	assert!(paused(&state));
	let changes = round(&mut state, Verdict::Ok);
	assert_eq!(changes.len(), 1);
	assert!(!changes[0].paused);
	assert!(!paused(&state));
}

#[test]
fn nothing_is_paused_when_every_list_fails_at_once() {
	let mut state = State::default();
	for _ in 0..5 {
		let changes = state.apply(
			&[
				(target("a.example"), Verdict::Refused),
				(target("b.example"), Verdict::NotListing),
			],
			true,
			1,
		);
		assert!(changes.is_empty());
	}
	assert!(state.resolver_suspected);
	assert!(state.paused().is_empty());
}

#[test]
fn a_round_that_blames_the_resolver_starts_the_row_again() {
	let mut state = State::default();
	round(&mut state, Verdict::NotListing);
	round(&mut state, Verdict::NotListing);
	state.apply(
		&[
			(target("a.example"), Verdict::NotListing),
			(target("b.example"), Verdict::NotListing),
		],
		true,
		1,
	);
	assert!(state.resolver_suspected);
	assert!(round(&mut state, Verdict::NotListing).is_empty());
	assert!(round(&mut state, Verdict::NotListing).is_empty());
	assert_eq!(round(&mut state, Verdict::NotListing).len(), 1);
	assert!(paused(&state));
}

/// A resolver that never answers.
struct Silent;

impl DnsLookup for Silent {
	fn txt(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(std::future::pending())
	}
	fn addresses(&self, _name: &str) -> Fut<'_, Vec<IpAddr>> {
		Box::pin(std::future::pending())
	}
	fn mx(&self, _name: &str) -> Fut<'_, Vec<String>> {
		Box::pin(std::future::pending())
	}
}

#[tokio::test(start_paused = true)]
async fn zones_are_probed_together_against_a_silent_resolver() {
	let targets: Vec<Target> = (0..16).map(|n| target(&format!("bl{n}.example"))).collect();
	let started = tokio::time::Instant::now();
	let probes = probe_all(&targets, &Silent).await;
	let timeout = std::time::Duration::from_secs(crate::dnsbl::own::LOOKUP_TIMEOUT_SECS);
	assert!(
		started.elapsed() < 2 * timeout + std::time::Duration::from_secs(1),
		"{:?}",
		started.elapsed()
	);
	assert_eq!(probes.len(), 16);
	assert!(
		probes
			.iter()
			.all(|probe| probe.verdict == Verdict::Unreachable)
	);
}

#[test]
fn a_single_list_that_says_nothing_is_not_paused() {
	for verdict in [Verdict::Refused, Verdict::NotListing] {
		let mut state = State::default();
		for _ in 0..5 {
			assert!(
				state
					.apply(&[(target("a.example"), verdict)], true, 1)
					.is_empty()
			);
		}
		assert!(state.resolver_suspected);
		assert!(!paused(&state));
	}
}

#[test]
fn with_pause_off_the_state_is_reported_and_nothing_is_paused() {
	let mut state = State::default();
	let changes = state.apply(&[(target("a.example"), Verdict::ListsEverything)], false, 1);
	assert!(changes.is_empty());
	assert_eq!(state.zones[0].state, Verdict::ListsEverything);
	assert!(state.paused().is_empty());
}

#[test]
fn a_pause_outlives_a_restart_and_ends_with_the_zone() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert_eq!(load(dir.path()), Ok(None));
	let mut state = State::default();
	round(&mut state, Verdict::ListsEverything);
	save(dir.path(), &state).expect("save");
	let mut restored = load(dir.path()).expect("load").expect("saved");
	assert!(paused(&restored));
	restored.restrict(&[target("b.example")], true);
	assert!(!paused(&restored));
}

#[tokio::test]
async fn a_paused_zone_is_not_queried_by_the_screens() {
	let handle = Paused::default();
	let checker = Dnsbl::new(["a.example".to_string()])
		.with_domain_zones(["a.example".to_string()])
		.with_url_zones(["a.example".to_string()])
		.with_paused(handle.clone());
	handle.replace(HashSet::from([
		(Test::Ip, "a.example".to_string()),
		(Test::Name, "a.example".to_string()),
	]));
	assert!(!checker.has_ip_zones());
	assert!(!checker.has_domain_zones());
	assert!(!checker.has_url_zones());
	let dns = Dns::answering(&[("4.3.2.1.a.example", Ok("127.0.0.2"))]);
	let address = "1.2.3.4".parse().expect("ip");
	assert_eq!(checker.check(address, &dns).await, DnsblOutcome::NotListed);
	assert_eq!(
		checker.check_domain("example.net", &dns).await,
		DnsblOutcome::NotListed
	);
	assert_eq!(
		checker
			.check_url_hosts(&["example.net".to_string()], &dns)
			.await,
		DnsblOutcome::NotListed
	);
	assert!(dns.asked.lock().expect("lock").is_empty());
	handle.replace(HashSet::new());
	assert!(matches!(
		checker.check(address, &dns).await,
		DnsblOutcome::Listed { .. }
	));
}

#[test]
fn a_list_that_lists_everything_again_starts_its_recovery_over() {
	let mut state = State::default();
	round(&mut state, Verdict::ListsEverything);
	round(&mut state, Verdict::Ok);
	assert!(round(&mut state, Verdict::ListsEverything).is_empty());
	assert!(round(&mut state, Verdict::Ok).is_empty());
	assert!(paused(&state));
	assert_eq!(round(&mut state, Verdict::Ok).len(), 1);
	assert!(!paused(&state));
}

#[test]
fn skipped_zones_do_not_count_towards_the_probed_limit() {
	let zones: Vec<String> = (0..=MAX_TARGETS)
		.map(|index| format!("z{index}.example"))
		.collect();
	let body = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 dnsbl_zones = {zones:?}\n\
		 [own_ip_blocklist]\nenabled = false\nzones = [\"z0.example\"]\n\
		 [dnsbl_health]\nskip_zones = {:?}\n",
		&zones[..MAX_TARGETS]
	);
	let dir = tempfile::tempdir().expect("tempdir");
	let file = dir.path().join("config.toml");
	std::fs::write(&file, body).expect("write");
	std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
	let config = Config::load(&file).expect("config loads");
	assert_eq!(probed(&config), [target("z64.example")]);
}

#[test]
fn a_state_file_over_the_limit_is_refused_and_not_read_as_its_prefix() {
	let dir = tempfile::tempdir().expect("tempdir");
	let limit = usize::try_from(MAX_STATE_BYTES).expect("fits");
	let mut body = "{\"zones\":[]}".to_string();
	body.push_str(&" ".repeat(limit - body.len()));
	std::fs::write(path(dir.path()), &body).expect("write");
	assert_eq!(load(dir.path()), Ok(Some(State::default())));
	body.push_str("trailing");
	std::fs::write(path(dir.path()), &body).expect("write");
	assert!(load(dir.path()).is_err());
}
