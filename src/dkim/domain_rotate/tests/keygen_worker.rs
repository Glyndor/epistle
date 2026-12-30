//! Making the RSA key of a domain's rotation must not hold the worker the
//! listeners share.

use std::sync::Arc;

use super::rsa::dual;
use super::support::{INTERVAL, Zone};

/// Stands for a generator that takes long: it fails, naming whether the
/// runtime went on meanwhile.
fn probe() -> Result<(String, String), String> {
	Err(match crate::util::blocking::runtime_goes_on() {
		true => "the runtime went on".into(),
		false => "the runtime stood still".into(),
	})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn making_the_rsa_key_of_a_rotation_leaves_the_worker_free() {
	let dir = tempfile::tempdir().expect("dir");
	let zone = Arc::new(Zone::default());
	let d = dual(dir.path(), &zone);
	let rotator = d.rotator(&zone).with_rsa_keygen(probe);
	let now = d.made_at + INTERVAL;
	// The tick runs on the worker, not on the thread that drives the test.
	let error = tokio::spawn(async move { rotator.tick(now).await.map_err(|e| e.to_string()) })
		.await
		.expect("tick")
		.expect_err("the generator fails");
	assert!(error.contains("the runtime went on"), "{error}");
}
