//! `epistle init`: the first-run assistant that lays down the answers,
//! generates the keys, and writes the configuration file.
//!
//! The public addresses the operator leaves out are proposed from the
//! host's own interfaces (`detect`). In automatic mode the `dns` step
//! publishes the records the written configuration needs, through the same
//! reconcile run as `epistle dns publish` (`dns_step`).

mod answers;
mod answers_none;
mod apply;
mod assistant;
mod compose;
mod compose_publish;
pub(crate) mod compose_read;
pub(crate) mod db_roles;
mod detect;
mod dns_step;
mod draft;
mod first_account;
mod guided;
mod guided_rules;
mod guided_session;
pub(crate) mod host_secrets;
pub(crate) mod host_sizing;
pub(crate) mod images;
mod plan;
mod ptr;
mod regenerate;
pub(crate) mod resources;
mod review;
mod turned_on;

pub use answers::Answers;
pub(crate) use apply::prepare_keys_for_update;
pub(crate) use compose::MAIL_STOP_GRACE_SECS;
pub(crate) use compose::certs_config;
pub use compose::compose_file_path;
pub(crate) use compose::panel_package::MANIFEST as PANEL_MANIFEST;
pub(crate) use compose::panel_secrets::LABEL as PANEL_KEY_LABEL;
pub(crate) use compose::panel_secrets::read_admin_id as panel_admin_id;
pub(crate) use compose::{DATABASE_NAME, DATABASE_PASSWORD_FILE, DATABASE_USER, HOST_EPISTLE_PATH};
pub(crate) use compose_publish::{
	CONTAINER_BIND, CONTAINER_BIND_DUAL, Narrowed, OverrideEntry, OverridePorts,
	announce_mixed_state, announce_narrowed, hosts_in_file as published_host_addresses,
	override_ports as operator_override_ports, plain_http as serves_plain_http,
	prepare as prepare_published_ports, preview as preview_published_ports,
};
#[cfg(test)]
pub(crate) use regenerate::regenerate;
#[cfg(test)]
pub(crate) use regenerate::rendered_for_tests;
pub(crate) use regenerate::{regenerate_in, regenerate_with};

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use answers::Warning;
use answers_none::Declined;
use apply::ApplyError;
use plan::Plan;

/// Operator-facing arguments, already extracted by the clap layer.
#[derive(Debug)]
pub struct Args {
	/// Path to the answers file; `None` means interactive.
	pub answers: Option<PathBuf>,
	/// Print the plan only; do not touch anything.
	pub dry_run: bool,
	/// Print the answers template and exit.
	pub print_answers: bool,
	/// Print the result as one JSON object on stdout: the plan for a dry
	/// run, the report after a run. The human plan and report stay on
	/// stderr either way.
	pub json: bool,
}

/// Exit codes: 0 done or nothing to do; 1 a step failed after
/// effects were applied (the report names which step); 2 nothing
/// was touched, either because the answers were invalid or
/// because a precondition stopped the run before any effect.
const EXIT_OK: u8 = 0;
const EXIT_PARTIAL: u8 = 1;
const EXIT_INVALID: u8 = 2;

/// Run the `init` command. The flow is one code path: the assistant
/// fills the same `Answers` structure the file deserialises. Every
/// question validates through the same rule.
pub fn run(args: Args) -> ExitCode {
	let probes = Probes {
		detector: &detect::LiveDetector,
		resolver: &ptr::system_resolver,
		meminfo: std::path::Path::new("/proc/meminfo"),
		panel_manifest: std::path::Path::new(compose::panel_package::MANIFEST),
		clock: &crate::clock::sync::probe,
		boot: &|path, out| crate::cli::status::print_boot_summary_at(path, out),
	};
	run_with(args, &probes, &mut crate::cli::style::stderr())
}

/// What `init` reads from the host and the network without changing
/// either: the interface list and the resolver behind the PTR block.
/// Injected so the tests use a scripted detector and the fake resolver.
struct Probes<'a> {
	detector: &'a dyn detect::Detector,
	/// Built only when there is an address to look up.
	resolver: &'a dyn Fn() -> Option<Box<dyn crate::spf::DnsLookup>>,
	/// The host's `/proc/meminfo`, which sizes the containers.
	meminfo: &'a std::path::Path,
	/// The pin file the `epistle-panel` package installs.
	panel_manifest: &'a std::path::Path,
	/// Whether the host keeps its clock synchronised.
	clock: &'a dyn Fn() -> crate::clock::sync::HostClock,
	/// Prints whether the stack would come back after a reboot.
	boot: &'a dyn Fn(&std::path::Path, &mut dyn Write),
}

/// [`run`] with the probes and the stream for the detection notices and
/// the PTR block injected.
fn run_with(args: Args, probes: &Probes, out: &mut dyn Write) -> ExitCode {
	let detector = probes.detector;
	if args.print_answers {
		if args.json {
			let result = serde_json::json!({ "answers_template": Answers::template().to_string() });
			return crate::cli::json_out::print(&mut std::io::stdout().lock(), &result);
		}
		println!("{}", Answers::template());
		return ExitCode::from(EXIT_OK);
	}
	let mut first_password = None;
	// The guided flow, with its steps, colours and draft, needs a terminal
	// to answer on. Any other invocation keeps the piped assistant this
	// command shipped with.
	let mut guided = false;
	let mut answers = match args.answers.as_ref() {
		Some(path) => match read_answers(path) {
			Ok((mut answers, declined)) => {
				detect::fill_missing(&mut answers, declined, detector, out);
				answers
			}
			Err(error) => {
				crate::cli::style::error(error);
				return ExitCode::from(EXIT_INVALID);
			}
		},
		None => match read_interactive(detector, args.json) {
			Ok(filled) => {
				first_password = filled.first_password;
				guided = filled.guided;
				filled.answers
			}
			Err(()) => return ExitCode::from(EXIT_INVALID),
		},
	};
	// Only a `true` the answers file itself gave is a demand `init` refuses to
	// leave unmet. One copied from an existing stack's compose file below is
	// an earlier choice, and the package may have been removed since.
	let demanded = answers.services.panel == Some(true);
	for note in host_sizing::fill(&mut answers, probes.meminfo) {
		let _ = writeln!(out, "{note}");
	}
	// After the sizing, which keeps the panel choice an existing stack recorded.
	let api = answers.services.api;
	match compose::panel_package::resolve(&mut answers, probes.panel_manifest, api, demanded) {
		Ok(notes) => {
			for note in notes {
				let _ = writeln!(out, "{note}");
			}
		}
		Err(error) => {
			crate::cli::style::error(error);
			return ExitCode::from(EXIT_INVALID);
		}
	}
	warn_unsynced_clock(&(probes.clock)(), out);
	compose::warn_low_nofile(compose::host_hard_nofile(), out);
	answers.normalise();
	match answers.validate() {
		Ok(warnings) => render_warnings(&warnings),
		Err(errors) => {
			for error in errors {
				crate::cli::style::error(format_args!("{error}"));
			}
			return ExitCode::from(EXIT_INVALID);
		}
	}
	// A name or address clash is found before any plan is shown or anything
	// written, in a dry run too.
	if let Some(first) = &answers.first_account
		&& let Err(why) = first_account::precheck(first, &answers.data_dir, &answers.config_path)
	{
		crate::cli::style::error(format_args!("first_account: {why}"));
		return ExitCode::from(EXIT_INVALID);
	}
	let plan = match apply::plan(&answers) {
		Ok(plan) => plan,
		Err(error) => {
			// A plan failure means a precondition stopped the run
			// before any effect: an existing config that cannot be
			// parsed, an incomplete key pair, a permissions refusal
			// on the keys dir. Nothing has been written, so the
			// exit code that says "look at what landed on your
			// machine" (1) is the wrong signal. 2 widens to cover
			// this case: nothing was touched.
			crate::cli::style::error(error);
			return ExitCode::from(EXIT_INVALID);
		}
	};
	if guided {
		let _ = review::render(&answers, out);
	}
	render_plan(&plan);
	let plan_lines = lines(|text| plan.write_to(&mut StringWriter::new(text)).is_ok());
	let result = |result: &str, report: &[String]| {
		let value = serde_json::json!({
			"result": result, "action": "init", "config": answers.config_path.display().to_string(),
			"plan": plan_lines, "report": report,
		});
		match args.json {
			true => crate::cli::json_out::print(&mut std::io::stdout().lock(), &value),
			false => ExitCode::from(EXIT_OK),
		}
	};
	if args.dry_run {
		let _ = writeln!(out, "dry-run: nothing was written");
		report_ptr(&answers, probes, out);
		return result("dry-run", &[]);
	}
	if args.answers.is_none()
		&& !confirm(std::io::stdin().lock(), crate::cli::style::stderr(), guided)
	{
		let mut out = crate::cli::style::stderr();
		let _ = writeln!(out, "aborted: nothing was written");
		return result("unchanged", &[]);
	}
	// From an answers file the password is read now, after the plan and
	// before anything is written, so a refused one leaves nothing behind.
	// The assistant already asked for it while filling the answers; the
	// guided flow defers it to here.
	if let (Some(first), None) = (&answers.first_account, &first_password) {
		match if guided {
			guided_session::password(&first.name()).map_err(|error| error.to_string())
		} else {
			first_account::read_password(first)
		} {
			Ok(password) => first_password = Some(password),
			Err(why) => {
				crate::cli::style::error(format_args!("first_account: {why}"));
				return ExitCode::from(EXIT_INVALID);
			}
		}
	}
	let mut outcome = apply::apply(&answers);
	if outcome.error.is_none()
		&& let (Some(first), Some(password)) = (&answers.first_account, &first_password)
		&& let Err(error) =
			first_account::create(first, password, &answers.config_path, &mut outcome.report)
	{
		outcome.error = Some(error);
	}
	if !outcome.report.steps.is_empty() {
		render_report(&outcome.report);
	}
	match outcome.error {
		None => {
			if guided {
				guided_session::finished(&answers, out);
			}
			report_ptr(&answers, probes, out);
			offer_warmup(&answers.data_dir, out);
			turned_on::render(&answers, out);
			(probes.boot)(&answers.config_path, out);
			let mut report = lines(|text| outcome.report.write_to(text).is_ok());
			if answers.mode == answers::Mode::Automatic && answers.dns.is_some() {
				let published = dns_step::publish(
					&answers.config_path,
					&|config: &crate::config::Config| config.dns.build_for_host(&config.hostname),
					std::time::SystemTime::now()
						.duration_since(std::time::UNIX_EPOCH)
						.map(|d| d.as_secs())
						.unwrap_or(0),
				);
				for line in &published {
					let _ = writeln!(out, "{}", crate::cli::term::sanitize(line));
				}
				report.extend(published);
			}
			result("saved", &report)
		}
		Some(error) => {
			crate::cli::style::error(error);
			ExitCode::from(EXIT_PARTIAL)
		}
	}
}

/// A notice, never a refusal, when the host clock is not synchronised: the
/// install works, but DKIM, certificates and tokens depend on a right clock.
/// `init` changes nothing about it.
fn warn_unsynced_clock(state: &crate::clock::sync::HostClock, out: &mut dyn Write) {
	use crate::clock::sync::{FIX, HostClock};
	let why = match state {
		HostClock::Synced => return,
		HostClock::Unsynced => "the host clock is not synchronised".to_string(),
		HostClock::Unknown(why) => {
			format!("cannot tell whether the host clock is synchronised ({why})")
		}
	};
	let _ = writeln!(
		out,
		"warning: {why}; DKIM signatures, certificate validity and token expiry depend on it. To fix: {FIX}."
	);
}

/// The answers file, and the address families it sets to `"none"`.
fn read_answers(path: &std::path::Path) -> Result<(Answers, Declined), ApplyError> {
	let raw = answers::read::read_file(path)?;
	let answers = toml::from_str(&raw).map_err(|error| {
		// Parser messages and source excerpts can both include credential values.
		let mut diagnostic = "invalid answers TOML".to_string();
		if let Some(span) = error.span() {
			let prefix = &raw[..span.start];
			let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
			let column = prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1;
			diagnostic.push_str(&format!(" at line {line}, column {column}"));
		}
		ApplyError::ConfigEncode(diagnostic)
	})?;
	Ok((answers, answers_none::declined(&raw)))
}

/// The answers a run collected by asking, and how they were asked.
struct Filled {
	answers: Answers,
	/// The first account's password. The assistant asks for it while it
	/// fills the answers; the guided flow leaves it `None` and reads it
	/// after the confirmation.
	first_password: Option<first_account::Password>,
	/// Whether the guided terminal flow asked.
	guided: bool,
}

/// Ask for the answers. A terminal without `--json` gets the guided flow,
/// which needs somewhere to type. Every other invocation, a pipe, a
/// redirected stderr or `--json`, keeps the assistant this command shipped
/// with: it reads the same `BufRead` and never requires a terminal.
fn read_interactive(detector: &dyn detect::Detector, json: bool) -> Result<Filled, ()> {
	let policy = guided_session::policy(json);
	if policy.interactive {
		return guided_session::run(detector, policy)
			.map(|answers| Filled {
				answers,
				first_password: None,
				guided: true,
			})
			.map_err(|error| {
				let _ = writeln!(std::io::stderr(), "error: {error}");
			});
	}
	let mut stdin = std::io::stdin().lock();
	let mut out = crate::cli::style::stderr();
	assistant::run(&mut stdin, &mut out, detector).map(|filled| Filled {
		answers: filled.answers,
		first_password: filled.first_password,
		guided: false,
	})
}

fn confirm<R: std::io::BufRead>(mut reader: R, mut out: impl std::io::Write, guided: bool) -> bool {
	if guided {
		return guided_session::confirm(&mut reader, &mut out, guided_session::policy(false));
	}
	assistant::confirm(&mut reader, &mut out).unwrap_or(false)
}

/// The reverse-DNS block for the addresses that ended up in `answers`,
/// typed, read from the file or detected. Informational only: the caller
/// returns the same exit code whatever it says, and without an address
/// there is no block and no resolver is built.
fn report_ptr(answers: &Answers, probes: &Probes, out: &mut dyn Write) {
	let addresses: Vec<std::net::IpAddr> = [
		answers.public_ipv4.map(std::net::IpAddr::V4),
		answers.public_ipv6.map(std::net::IpAddr::V6),
	]
	.into_iter()
	.flatten()
	.collect();
	if addresses.is_empty() {
		return;
	}
	let resolver = (probes.resolver)();
	ptr::render(&answers.hostname, &addresses, resolver.as_deref(), out);
}

/// Offer the IP warm-up to a new install: one whose data directory has
/// no warm-up settings yet. It stays off until the operator starts it, as
/// on every install that predates it.
fn offer_warmup(data_dir: &std::path::Path, out: &mut dyn Write) {
	if crate::queue::warmup::settings::path(data_dir).exists() {
		return;
	}
	let _ = writeln!(
		out,
		"warm-up: a new sending address has no reputation yet, and large receivers defer or \
		 junk its mail when the volume jumps. To ramp it up per receiver group, run\n  \
		 epistle warmup plan --ip-age 0d --daily-volume <recipients a day>\n\
		 and then the same with `start`."
	);
}

fn render_warnings(warnings: &[Warning]) {
	for warning in warnings {
		crate::cli::style::warn(format_args!("{warning}"));
	}
}

fn render_plan(plan: &Plan) {
	let mut rendered = String::new();
	let _ = plan.write_to(&mut rendered);
	let mut out = crate::cli::style::stderr();
	escaped(&mut out, "plan:", &rendered);
}

fn render_report(report: &apply::Report) {
	let mut rendered = Vec::new();
	let _ = report.write_to(&mut rendered);
	let mut out = crate::cli::style::stderr();
	escaped(&mut out, "report:", &String::from_utf8_lossy(&rendered));
}

/// Write a rendered block to the terminal with every control and invisible
/// formatting character escaped. The plan and the report carry values that
/// came from the answers or from a saved draft, and a terminal executes the
/// escape sequence it finds there. The serialized values keep the original
/// bytes.
fn escaped(out: &mut impl Write, title: &str, body: &str) {
	let _ = writeln!(out, "{title}");
	for line in body.lines() {
		let _ = writeln!(out, "{}", crate::cli::term::sanitize(line));
	}
}

/// The non-empty lines `write` renders into a buffer, trimmed, for the
/// `--json` result.
fn lines(write: impl FnOnce(&mut Vec<u8>) -> bool) -> Vec<String> {
	let mut text = Vec::new();
	write(&mut text);
	String::from_utf8_lossy(&text)
		.lines()
		.map(str::trim)
		.filter(|line| !line.is_empty())
		.map(str::to_string)
		.collect()
}

/// Tiny `fmt::Write` adapter that proxies into a `std::io::Write`.
struct StringWriter<W: std::io::Write> {
	inner: W,
}

impl<W: std::io::Write> StringWriter<W> {
	fn new(inner: W) -> Self {
		Self { inner }
	}
}

impl<W: std::io::Write> std::fmt::Write for StringWriter<W> {
	fn write_str(&mut self, s: &str) -> std::fmt::Result {
		self.inner
			.write_all(s.as_bytes())
			.map_err(|_| std::fmt::Error)
	}
}

#[cfg(test)]
mod tests;
