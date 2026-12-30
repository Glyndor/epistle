//! Making the RSA key of a rotation must not hold the worker the listeners
//! share.

use super::crash::{NOW, Start, Visibility};
use super::rsa_lab::{RsaLab, skipped};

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
	let lab = match RsaLab::new(Start::RotationDue) {
		Ok(lab) => lab,
		Err(reason) => return skipped(&reason),
	};
	let (_signer, rotator) = lab.start(Visibility::AfterOneWait, true);
	let rotator = rotator.with_rsa_keygen(probe);
	// The tick runs on the worker, not on the thread that drives the test.
	let error = tokio::spawn(async move { rotator.tick(NOW).await.map_err(|e| e.to_string()) })
		.await
		.expect("tick")
		.expect_err("the generator fails");
	assert!(error.contains("the runtime went on"), "{error}");
}
