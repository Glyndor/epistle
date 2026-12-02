//! The warnings of the script store never carry an account's name.

use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt;

use super::*;

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
	fn on_event(
		&self,
		event: &tracing::Event<'_>,
		_ctx: tracing_subscriber::layer::Context<'_, S>,
	) {
		let mut text = String::new();
		event.record(
			&mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
				use std::fmt::Write;
				let _ = write!(&mut text, "{field}={value:?};");
			},
		);
		self.0.lock().expect("lines").push(text);
	}
}

const ACCOUNT: &str = "privacy-probe-account";

fn captured(prepare: impl FnOnce(&std::path::Path)) -> Vec<String> {
	crate::cli::trace::capture::keep_callsites_live();
	let lines = Lines::default();
	let _guard =
		tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
	let dir = tempfile::tempdir().expect("tempdir");
	let sieve = dir.path().join(ACCOUNT).join("sieve");
	std::fs::create_dir_all(&sieve).expect("mkdir");
	prepare(&sieve);
	ScriptStore::new(dir.path(), ACCOUNT).list().expect("list");
	let taken = lines.0.lock().expect("lines").clone();
	taken
}

fn assert_private(lines: &[String]) {
	assert!(!lines.is_empty(), "no warning was logged");
	let pseudonym = crate::log_id::account(ACCOUNT);
	for line in lines {
		assert!(!line.contains(ACCOUNT), "{line}");
		assert!(line.contains(&pseudonym), "{line}");
	}
}

#[test]
fn a_name_that_is_not_valid_is_logged_without_the_account() {
	let lines = captured(|sieve| {
		std::fs::write(sieve.join("bad\u{2028}name.sieve"), "keep;\r\n").expect("write");
	});
	assert_private(&lines);
}

#[test]
fn too_many_scripts_is_logged_without_the_account() {
	let lines = captured(|sieve| {
		for n in 0..=MAX_SCRIPTS {
			std::fs::write(sieve.join(format!("s{n}.sieve")), "keep;\r\n").expect("write");
		}
	});
	assert_private(&lines);
}
