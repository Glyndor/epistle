//! What the import report shows of names the source controls: a control
//! sequence in a skipped item or its reason reaches the report as text, and
//! never as bytes the terminal would act on.

use super::*;
use crate::migrate::import::Plan;

fn config_in(dir: &Path) -> PathBuf {
	let data = dir.join("data");
	std::fs::create_dir_all(&data).expect("data");
	let file = dir.join("mail.toml");
	std::fs::write(
		&file,
		format!(
			"hostname = \"mail.new.example\"\ndata_dir = \"{}\"\ndomains = []\n",
			data.display()
		),
	)
	.expect("config");
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	file
}

#[test]
fn a_skipped_name_from_the_source_is_printed_without_control_bytes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config_in(dir.path());
	let mut plan = Plan {
		source: "stalwart".into(),
		..Plan::default()
	};
	plan.skip("account \u{1b}[2Jeve", "reason \u{1b}[31m");
	let args = ImportArgs {
		passwords_out: None,
		password_reset: false,
		merge: false,
		dry_run: true,
		json: false,
	};
	let mut out = Vec::new();
	let (code, changed) = import(&config, Ok(plan), &args, &mut out);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(!changed);
	let text = String::from_utf8(out).expect("utf-8");
	assert!(text.contains("skipped "), "{text}");
	assert!(!text.contains('\u{1b}'), "{text:?}");
}

/// The source name is printed as text: a control sequence in it never reaches
/// the terminal as bytes.
#[test]
fn the_source_name_is_printed_without_control_bytes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = config_in(dir.path());
	let plan = Plan {
		source: "mox\u{1b}[2J".into(),
		..Plan::default()
	};
	let args = ImportArgs {
		passwords_out: None,
		password_reset: false,
		merge: false,
		dry_run: true,
		json: false,
	};
	let mut out = Vec::new();
	let (_, _) = import(&config, Ok(plan), &args, &mut out);
	let text = String::from_utf8(out).expect("utf-8");
	assert!(
		text.lines().any(|line| line.starts_with("source: mox")),
		"{text}"
	);
	assert!(!text.contains('\u{1b}'), "{text:?}");
}

/// A failure of the apply is printed as a `not done:` line that names it.
#[test]
fn a_failed_item_is_printed_as_not_done() {
	let plan = Plan {
		source: "stalwart".into(),
		..Plan::default()
	};
	let outcome = Outcome {
		failures: vec!["alias team@other.example refused".into()],
		..Outcome::default()
	};
	let args = ImportArgs {
		passwords_out: None,
		password_reset: false,
		merge: false,
		dry_run: false,
		json: false,
	};
	let mut out = Vec::new();
	print(&mut out, &plan, &outcome, &args, None);
	let text = String::from_utf8(out).expect("utf-8");
	assert!(
		text.contains("not done: alias team@other.example refused"),
		"{text}"
	);
}
