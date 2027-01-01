//! `epistle verify-dns`: query the live DNS for each configured domain and
//! report drift from the records epistle expects. Read-only.

use std::process::ExitCode;

use anstyle::Style;

use crate::cli::term::live::{Steps, quiet};
use crate::cli::{term, term::Decor};
use crate::config::Config;
use crate::dns::verify::{DomainPlan, Finding, HostPlan, Report};
use crate::spf::{DnsLookup, SystemDns};
use crate::{dns, dns::Outcome, dns::Status};

/// Run the DNS check against the system resolver.
pub(in crate::cli) fn run(config: &Config, json: bool, out: &mut impl std::io::Write) -> ExitCode {
	run_with_writers(config, json, out, &mut crate::cli::style::stderr())
}

/// Same as [`run`], but writes the startup warnings (and any errors
/// during resolver construction) to a caller-supplied stream. Lives
/// separately so a test can assert on the warning text without forking
/// the process.
pub(in crate::cli) fn run_with_writers(
	config: &Config,
	json: bool,
	out: &mut impl std::io::Write,
	err: &mut impl std::io::Write,
) -> ExitCode {
	emit_single_signature_warning(config, err);
	let dns = match SystemDns::from_system() {
		Ok(dns) => dns,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot start resolver: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let runtime = match tokio::runtime::Runtime::new() {
		Ok(runtime) => runtime,
		Err(error) => {
			crate::cli::style::error(format_args!("cannot start async runtime: {error}"));
			return ExitCode::FAILURE;
		}
	};
	// Resolve the configured selectors once so a broken rotation state
	// surfaces here (the per-domain loop would have to fail mid-run
	// otherwise). The selectors are also re-derived per domain inside
	// `report` so a `[dkim.domain]` override replaces the default for
	// the domain it names.
	match dkim_default_selectors(config) {
		Ok(_) => {}
		Err(error) => {
			crate::cli::style::error(format_args!("{error}"));
			return ExitCode::FAILURE;
		}
	}
	let progress = crate::cli::style::Progress::start("checking");
	runtime.block_on(report(
		&config.domains,
		&config.hostname,
		config.public_ipv4,
		config.public_ipv6,
		&dns,
		config,
		(json, out),
		progress,
	))
}

/// Write the single-signature DKIM warning to `err` when the configuration
/// would otherwise sign outbound mail with one key only. Lives here so
/// `verify-dns` and `config-check` can share the call site, and so a
/// test can capture it through an in-memory writer without going through
/// the process boundary.
pub(in crate::cli) fn emit_single_signature_warning(
	config: &Config,
	err: &mut impl std::io::Write,
) {
	if let Some(warning) = crate::cli::serve::tasks::single_signature_dkim_warning(config) {
		crate::cli::style::warn_to(err, warning);
	}
}

pub(in crate::cli) use crate::dns::verify::{dkim_default_selectors, dkim_selectors_for};

/// The exit code of a run that saw nothing wrong and could not check
/// everything.
const UNKNOWN: u8 = 3;

/// Check the hostname's addresses and their reverse DNS first, then every
/// domain. The exit code is `0` when every record was verified, `1` when one
/// is missing or wrong and [`UNKNOWN`] when none is but a lookup failed. Each
/// check rewrites the progress line on stderr so a long run does not look
/// stuck.
///
/// The selector list for each domain is looked up through `config`:
/// `[dkim.domain]` overrides replace the default, every other hosted
/// domain uses the configured `[dkim]` selectors.
#[allow(clippy::too_many_arguments)]
async fn report(
	domains: &[String],
	hostname: &str,
	public_ipv4: Option<std::net::Ipv4Addr>,
	public_ipv6: Option<std::net::Ipv6Addr>,
	dns: &dyn DnsLookup,
	config: &Config,
	(json, out): (bool, &mut impl std::io::Write),
	mut progress: crate::cli::style::Progress,
) -> ExitCode {
	let decor = crate::cli::term::stdout(json);
	let mut groups: Vec<serde_json::Value> = Vec::new();
	let mut print_group = |out: &mut _, report: &Report, separator, decor| {
		if json {
			groups.push(report.json());
		} else {
			print_group(out, &report.name, &report.checks, separator, decor);
		}
	};
	let labels: Vec<&str> = std::iter::once(hostname)
		.chain(domains.iter().map(String::as_str))
		.collect();
	let mut steps = Steps::start(&labels, false);
	steps.begin(hostname);
	// The plans read the signing keys and the certificate from disk.
	let planned = {
		let (config, hostname, domains) = (config.clone(), hostname.to_string(), domains.to_vec());
		tokio::task::spawn_blocking(move || {
			let host = HostPlan::of(&config, &hostname, public_ipv4, public_ipv6);
			let plans: Vec<_> = domains
				.iter()
				.map(|domain| DomainPlan::of(&config, &hostname, domain))
				.collect();
			(host, plans)
		})
		.await
	};
	let (host_plan, plans) = match planned {
		Ok(planned) => planned,
		Err(error) => {
			crate::cli::style::error(format_args!("{error}"));
			return ExitCode::FAILURE;
		}
	};
	let host = crate::dns::verify::check_host_plan(&host_plan, dns).await;
	steps.clear();
	let mut outcome = Outcome::of(host.checks.iter().map(|finding| &finding.check));
	print_group(out, &host, ":", decor);
	let mut done = 0;
	for _ in &host.checks {
		done += 1;
		if !steps.is_live() {
			progress.tick(done);
		}
	}
	for (domain, plan) in domains.iter().zip(plans) {
		steps.begin(domain);
		let plan = match plan {
			Ok(plan) => plan,
			Err(error) => {
				crate::cli::style::error(format_args!("{error}"));
				return ExitCode::FAILURE;
			}
		};
		let report = crate::dns::verify::check_domain_plan(&plan, dns).await;
		steps.clear();
		print_group(out, &report, " \u{2014}", decor);
		for _ in &report.checks {
			done += 1;
			if !steps.is_live() {
				progress.tick(done);
			}
		}
		outcome = outcome.and(Outcome::of(
			report.checks.iter().map(|finding| &finding.check),
		));
	}
	let summary = match outcome {
		Outcome::Ok => format!("verified {done} records across {} domains", domains.len()),
		Outcome::Drift => "DNS drift detected".to_string(),
		Outcome::Unknown => "nothing wrong seen, but some records could not be checked".to_string(),
	};
	if steps.is_live() {
		steps.conclude(outcome == Outcome::Ok, &summary);
	} else {
		progress.finish(&summary);
	}
	let code = match outcome {
		Outcome::Ok => ExitCode::SUCCESS,
		Outcome::Drift => ExitCode::FAILURE,
		Outcome::Unknown => ExitCode::from(UNKNOWN),
	};
	if json {
		let result = crate::dns::verify::result_json(outcome, &groups);
		if crate::cli::json_out::print(out, &result) != ExitCode::SUCCESS {
			return ExitCode::FAILURE;
		}
	}
	code
}

/// Write one group (`name:` and a line per record) in one go, with any
/// spinner row erased first so the group starts on a clean line.
fn print_group(
	out: &mut impl std::io::Write,
	name: &str,
	checks: &[Finding],
	separator: &str,
	decor: Option<Decor>,
) {
	let mut text = format!("{}\n", group(name, decor));
	for finding in checks {
		let check = &finding.check;
		let record = match decor {
			Some(decor) => line(check, separator, decor),
			None => format!(
				"  {} {}{separator} {}",
				symbol(&check.status),
				check.kind,
				check.detail
			),
		};
		text.push_str(&record);
		text.push('\n');
		if check.status != Status::Ok {
			text.push_str(&evidence(finding));
		}
	}
	let _ = quiet(|| out.write_all(text.as_bytes()));
}

/// The value to publish and the answers, under a record that is not `ok`.
/// Each value stays whole on its line, whatever the width, so it can be
/// copied into the zone.
fn evidence(finding: &Finding) -> String {
	let mut lines = String::new();
	if let Some(expected) = &finding.expected {
		lines.push_str(&format!("      expected: {}\n", term::sanitize(expected)));
	}
	match &finding.found {
		Some(values) if values.is_empty() => lines.push_str("      found: nothing\n"),
		Some(values) => {
			for value in values {
				lines.push_str(&format!("      found: {}\n", term::sanitize(value)));
			}
		}
		// No answer to show: a failed lookup says so, and a record that was
		// not looked up has no `found` line.
		None if finding.check.status == Status::LookupError => {
			lines.push_str("      found: lookup failed\n");
		}
		None => {}
	}
	lines
}

/// The `name:` line that opens a group, bold on a terminal.
fn group(name: &str, decor: Option<Decor>) -> String {
	let text = format!("{name}:");
	match decor {
		Some(decor) => term::paint(
			Style::new().bold(),
			&term::fit(&text, decor.width),
			decor.colour,
		),
		None => text,
	}
}

/// One record on a terminal (`  ✘ missing  MX` and its detail), cut to the width
/// and painted after the cut.
fn line(check: &dns::Check, separator: &str, decor: Decor) -> String {
	// A lookup error is inconclusive, not a failure, so it is yellow.
	let (word, tone) = match check.status {
		Status::Ok => ("ok", term::Tone::Good),
		Status::Missing => ("missing", term::Tone::Bad),
		Status::LookupError => ("error", term::Tone::Warn),
		// Off by choice: the configuration skips the group, so the record
		// is not there on purpose.
		Status::Skipped => ("skipped", term::Tone::Off),
	};
	let state = format!("{} {word}", tone.mark());
	// Padded to the longest state, `✘ missing`, so the records line up.
	let padding = " ".repeat(9usize.saturating_sub(term::columns(&state)));
	let rest = term::sanitize(&format!("{}{separator} {}", check.kind, check.detail));
	let room = decor.width.saturating_sub(4 + 9);
	let painted = term::paint(tone.style(), &state, decor.colour);
	format!("  {painted}{padding}  {}", term::fit(&rest, room))
}

/// A status glyph for the report line.
fn symbol(status: &Status) -> &'static str {
	match status {
		Status::Ok => "ok  ",
		Status::Missing => "MISS",
		Status::LookupError => "err ",
		Status::Skipped => "skip",
	}
}

#[cfg(test)]
mod tests;
