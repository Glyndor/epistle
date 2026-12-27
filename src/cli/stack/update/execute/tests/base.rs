//! Tests for carrying out a `stack update`.

use std::path::PathBuf;

use super::super::super::{Step, UpdatePlan};
use super::{UpdateHost, execute};
use crate::cli::stack::images::{Change, Outcome};

#[derive(Default)]
struct Fake {
	database: bool,
	/// Whether the compose file runs the certificates container.
	certs: bool,
	calls: Vec<String>,
	fail: Option<&'static str>,
	/// Areas `status` reports failing after the restart.
	failing: Vec<(String, String)>,
	/// The areas the update judged after the restart.
	judged: Vec<crate::cli::status::CheckArea>,
	logged: Vec<String>,
	/// Whether the harden step finds a superuser to take apart.
	superuser: bool,
	/// What the update asked `prepare_keys` for, as to the panel.
	panel_asked: Option<bool>,
	/// The services `up -d` recreates.
	recreated: Vec<&'static str>,
	/// The services whose `restart` leaves them with the same start.
	stuck: Vec<&'static str>,
	/// The services with no container until `up -d` creates them.
	absent: Vec<&'static str>,
	/// How many times each service has started since the update began.
	starts: std::collections::BTreeMap<String, i64>,
	/// The version the services report; `None` is the installed one.
	version: Option<&'static str>,
	/// How many of the next start-time reads fail.
	unreadable: usize,
	/// The services whose merged definition does not mount the host binary.
	unmounted: Vec<&'static str>,
	/// Where the merged definition binds the host binary, when not on its own path.
	bound_at: Option<&'static str>,
	/// Whether the compose file on disk lets `mail` write the directory of the
	/// configuration `certs` starts with.
	mail_unprotected: bool,
	/// The dump the last `keep_dump` wrote, which a later attempt finds until
	/// the update ends.
	kept: Option<PathBuf>,
}

impl Fake {
	fn call(&mut self, name: &'static str, detail: String) -> Result<(), String> {
		self.calls.push(format!("{name}{detail}"));
		if self.fail == Some(name) {
			return Err(format!("{name} failed"));
		}
		Ok(())
	}
}

impl UpdateHost for Fake {
	fn has_database(&self) -> bool {
		self.database
	}
	fn dump(&mut self) -> Result<Vec<u8>, String> {
		self.call("dump", String::new())?;
		Ok(b"-- sql".to_vec())
	}
	fn keep_dump(&mut self, _: &[u8]) -> Result<PathBuf, String> {
		self.call("keep", String::new())?;
		let path = PathBuf::from("/data/backups/pre-0.12.0-20261012T000000Z.sql.gz");
		self.kept = Some(path.clone());
		Ok(path)
	}
	fn earlier_dump(&self) -> Option<PathBuf> {
		self.kept.clone()
	}
	fn discard_dumps(&mut self) -> Result<usize, String> {
		self.kept = None;
		self.call("discard", String::new())?;
		Ok(1)
	}
	fn discard_images(&mut self, change: &Change) -> Result<Outcome, String> {
		self.call("images", format!(" {}", change.retired.join(",")))?;
		Ok(Outcome {
			removed: vec!["docker.io/clamav/clamav:1.5@sha256:old".to_string()],
			kept: vec!["ghcr.io/glyndor/epistle:0.12.5: a container still uses it".to_string()],
		})
	}
	fn harden_database(&mut self) -> Result<bool, String> {
		self.call("harden", String::new())?;
		Ok(self.superuser)
	}
	fn prepare_keys(&mut self, panel: bool) -> Result<Vec<String>, String> {
		self.panel_asked = Some(panel);
		self.call("keys", String::new())?;
		Ok(vec!["moved a key".to_string()])
	}
	fn write_compose(&mut self, _: &str) -> Result<(), String> {
		self.call("write", String::new())
	}
	fn podup(&mut self, step: &[String]) -> Result<(), String> {
		self.call("podup", format!(" {}", step.join(" ")))?;
		let words: Vec<&str> = step.iter().map(String::as_str).collect();
		if self.fail == Some("restart") && words.first() == Some(&"restart") {
			return Err("restart failed".to_string());
		}
		match words.as_slice() {
			["up", "-d"] => {
				self.absent.clear();
				for service in &self.recreated {
					*self.starts.entry(service.to_string()).or_default() += 1;
				}
			}
			["restart", service] if !self.stuck.contains(service) => {
				*self.starts.entry(service.to_string()).or_default() += 1;
			}
			_ => {}
		}
		Ok(())
	}
	fn started_at(&mut self, service: &str) -> Result<Option<i64>, String> {
		if self.unreadable > 0 {
			self.unreadable -= 1;
			return Err("podup ps failed".to_string());
		}
		if self.absent.contains(&service) {
			return Ok(None);
		}
		Ok(Some(100 + self.starts.get(service).copied().unwrap_or(0)))
	}
	fn running_version(&mut self, service: &str, path: &str) -> Result<String, String> {
		let detail = if path == "/usr/bin/epistle" {
			format!(" {service}")
		} else {
			format!(" {service} {path}")
		};
		self.call("version", detail)?;
		Ok(self
			.version
			.unwrap_or(env!("CARGO_PKG_VERSION"))
			.to_string())
	}
	fn wait_healthy(&mut self, service: &str) -> Result<(), String> {
		self.call("healthy", format!(" {service}"))
	}
	fn host_binary_services(
		&mut self,
		candidates: &[&'static str],
	) -> Result<Vec<(&'static str, String)>, String> {
		if self.fail == Some("mounts") {
			return Err("mounts failed".to_string());
		}
		let bound = self.bound_at.unwrap_or("/usr/bin/epistle");
		Ok(candidates
			.iter()
			.copied()
			.filter(|service| !self.unmounted.contains(service))
			.map(|service| (service, bound.to_string()))
			.collect())
	}
	fn runs_certs(&self) -> bool {
		self.certs
	}
	fn mail_unprotected(&self) -> bool {
		self.mail_unprotected
	}
	fn wait_steady(&mut self, service: &str) -> Result<(), String> {
		self.calls.push(format!("steady {service}"));
		if self.fail == Some("steady") {
			return Err(format!("the {service} container did not stay up"));
		}
		Ok(())
	}
	fn failing_areas(&mut self, areas: &[crate::cli::status::CheckArea]) -> Vec<(String, String)> {
		self.calls.push("status".into());
		self.judged = areas.to_vec();
		self.failing.clone()
	}
	fn log(&mut self, line: &str) {
		self.logged.push(line.to_string());
	}
}

fn plan(rewrite: bool) -> UpdatePlan {
	UpdatePlan {
		rewrite: rewrite.then(|| "{}".to_string()),
		diff: Vec::new(),
		notes: Vec::new(),
		steps: vec![Step(vec!["up".into(), "-d".into()])],
		host_binary: vec!["mail"],
		config_path: PathBuf::from("/etc/epistle/mail.toml"),
		panel: false,
		images: Change {
			retired: vec!["ghcr.io/glyndor/epistle:0.12.5".to_string()],
			current: vec!["gcr.io/distroless/static-debian13:nonroot@sha256:new".to_string()],
		},
	}
}

mod dumps;
mod images;
mod restarts;
mod steps;
