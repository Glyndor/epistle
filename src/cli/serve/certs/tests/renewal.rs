//! What the certificates role renews with, and where it keeps it.

use super::*;
use crate::dns::skip::SkipGroup;

fn job(dir: &std::path::Path) -> RenewalJob {
	job_of(config(dir, Some("dns-01"), true))
}

fn job_of(config: Config) -> RenewalJob {
	let acme = requirements(&config).expect("requirements").clone();
	let provider = config
		.dns
		.build_for_host(&config.hostname)
		.expect("provider from the token file");
	renewal(
		&config,
		&acme,
		Arc::new(crate::acme::http01::ChallengeStore::new()),
		(provider.clone(), config.hostname.clone()),
		Arc::new(crate::dns::provider::live::LiveProvider::fixed(provider)),
	)
}

/// `mail` mounts data_dir read-write: a key kept there would be readable by
/// the process that takes SMTP from the internet.
#[test]
fn the_account_key_is_read_outside_data_dir() {
	let dir = tempfile::tempdir().expect("directory");
	let job = job(dir.path());
	let data_dir = dir.path().join("data");
	// A failure message is a log: it names the rule, not the path.
	assert!(
		!job.account_key.starts_with(&data_dir),
		"the account key path is under data_dir"
	);
	assert_eq!(
		job.account_key,
		crate::cli::init::host_secrets::acme_account_key(&data_dir)
	);
	assert_ne!(
		job.account_key,
		crate::acme::renew::account_key_path(&data_dir)
	);
}

/// Nothing is served from this process, so a new pair only lands on disk,
/// where `mail` picks it up.
#[test]
fn the_pair_is_written_to_data_dir_and_no_acceptor_is_reloaded() {
	let dir = tempfile::tempdir().expect("directory");
	let job = job(dir.path());
	assert!(job.reloadable.is_none());
	assert_eq!(job.data_dir, dir.path().join("data"));
	assert_eq!(job.renew_before_days, 30);
	assert_eq!(job.domains, ["mail.example.org"]);
}

#[test]
fn the_tlsa_record_follows_the_certificate_from_this_role() {
	let dir = tempfile::tempdir().expect("directory");
	let mut config = config(dir.path(), Some("dns-01"), true);
	config.dns_publish.dane = true;
	let job = job_of(config);
	let (_, hostname) = job.tlsa.as_ref().expect("TLSA publisher");
	assert_eq!(hostname, "mail.example.org");
}

/// `dane` is off by default: a zone that is not signed gets no TLSA record
/// from the certificates role either.
#[test]
fn the_tlsa_record_is_left_out_while_dane_is_off() {
	let dir = tempfile::tempdir().expect("directory");
	let job = job(dir.path());
	assert!(job.tlsa.is_none(), "a TLSA record would be published");
}

#[test]
fn a_skipped_tlsa_record_is_left_out_even_with_dane_on() {
	let dir = tempfile::tempdir().expect("directory");
	let mut config = config(dir.path(), Some("dns-01"), true);
	config.dns_publish.dane = true;
	config.dns_publish.skip = vec![SkipGroup::Tlsa];
	let job = job_of(config);
	assert!(
		job.tlsa.is_none(),
		"a skipped TLSA record would be published"
	);
}
