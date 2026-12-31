//! Validation and `[[transport]]` edits behind `relay add` and `relay remove`.

use toml_edit::Value;

use super::{Target, find};
use crate::cli::config_edit::ConfigDocument;
use crate::cli::resource::ResourceError;
use crate::config::{Config, RelayTls, TransportKind};

/// Everything `relay add` was asked to write.
pub(super) struct Request {
	pub target: Target,
	pub host: String,
	pub port: Option<u16>,
	pub tls: RelayTls,
	pub username: Option<String>,
	pub password: Option<String>,
	pub password_stdin: bool,
	pub socks_proxy: Option<String>,
}

fn is_relay(table: &dyn toml_edit::TableLike) -> bool {
	table.get("kind").and_then(|kind| kind.as_str()) == Some("relay")
}

fn check_host(host: &str) -> Result<(), String> {
	let valid = !host.is_empty()
		&& host.len() <= 253
		&& host
			.chars()
			.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'));
	if valid {
		Ok(())
	} else {
		Err(format!(
			"--host \"{host}\" is not a host name or address (letters, digits, '-', '.', '_' and ':')"
		))
	}
}

fn check_proxy(proxy: &str) -> Result<(), String> {
	let valid = proxy.rsplit_once(':').is_some_and(|(host, port)| {
		check_host(host).is_ok() && port.parse::<u16>().is_ok_and(|port| port != 0)
	});
	if valid {
		Ok(())
	} else {
		Err(format!("--socks-proxy \"{proxy}\" must be HOST:PORT"))
	}
}

fn check_target(target: &Target) -> Result<Target, String> {
	let mut target = target.clone();
	if let Some(account) = &target.account
		&& (account.is_empty() || account.contains(|c: char| c.is_whitespace() || c == '@'))
	{
		return Err(format!(
			"--account \"{account}\" is not a local account name"
		));
	}
	if let Some(domain) = &target.domain {
		target.domain = Some(crate::cli::resource::dns_name("--domain", domain)?);
	}
	Ok(target)
}

/// The port of a smarthost spoken to with `tls`, when none is named.
fn default_port(tls: RelayTls) -> u16 {
	match tls {
		RelayTls::Implicit => 465,
		RelayTls::Starttls => 587,
		RelayTls::Opportunistic => 25,
	}
}

pub(super) fn add(
	document: &mut ConfigDocument,
	config: &Config,
	request: Request,
) -> Result<(), String> {
	let target = check_target(&request.target)?;
	check_host(&request.host)?;
	if let Some(proxy) = &request.socks_proxy {
		check_proxy(proxy)?;
	}
	if request.port == Some(0) {
		return Err("--port must be between 1 and 65535".into());
	}
	if request.password_stdin && request.username.is_none() {
		return Err("--password-stdin needs --username".into());
	}
	if let Some(other) = config
		.transport
		.iter()
		.find(|rule| rule.kind != TransportKind::Relay && target.matches(rule))
	{
		return Err(format!(
			"{} already has a {:?} transport rule; remove it from the configuration first",
			capitalize(&target.describe()),
			other.kind
		));
	}
	let existing = find(config, &target).ok();
	let auth = match request.username.as_deref() {
		None => None,
		Some(user) if user.is_empty() || user.chars().any(char::is_control) => {
			return Err("--username must not be empty or contain control characters".into());
		}
		Some(_) if request.tls == RelayTls::Opportunistic => {
			return Err(
				"--username requires --tls starttls or implicit: credentials are never sent in \
				 plaintext"
					.into(),
			);
		}
		Some(user) => {
			let password = request
				.password
				.clone()
				.or_else(|| existing.and_then(|rule| rule.password.clone()))
				.ok_or("--username needs --password-stdin: pipe the password in as one line")?;
			let name = config
				.transport
				.iter()
				.position(|rule| rule.kind == TransportKind::Relay && target.matches(rule))
				.map(|index| format!("transport[{index}].password"));
			let was_sealed = name
				.as_ref()
				.is_some_and(|name| config.sealing.sealed.contains(name));
			let name = name.as_deref().unwrap_or("transport.password");
			let password = crate::config::sealed::seal_new(config, name, &password, was_sealed)?;
			Some((user.to_string(), password))
		}
	};
	let port = request.port.unwrap_or(default_port(request.tls));
	let string = |value: &str| Some(Value::from(value));
	let fields = [
		("account", target.account.as_deref().and_then(string)),
		("domain", target.domain.as_deref().and_then(string)),
		("kind", string("relay")),
		("host", string(&request.host)),
		("port", Some(Value::from(i64::from(port)))),
		// STARTTLS keeps its older spelling, which earlier versions read.
		(
			"starttls",
			(request.tls == RelayTls::Starttls).then(|| Value::from(true)),
		),
		(
			"tls",
			(request.tls == RelayTls::Implicit).then(|| Value::from("implicit")),
		),
		("username", auth.as_ref().and_then(|(user, _)| string(user))),
		("password", auth.as_ref().and_then(|(_, pass)| string(pass))),
		(
			"socks_proxy",
			request.socks_proxy.as_deref().and_then(string),
		),
	];
	document.upsert_where(
		"transport",
		&|table| target.matches_table(table) && is_relay(table),
		&fields,
	)
}

/// An unknown target is a refusal (exit code 2); the rest are failures.
pub(super) fn remove(
	document: &mut ConfigDocument,
	config: &Config,
	target: &Target,
) -> Result<(), ResourceError> {
	let target = check_target(target)?;
	find(config, &target).map_err(ResourceError::refused)?;
	document.remove_where("transport", &|table| {
		target.matches_table(table) && is_relay(table)
	})?;
	Ok(())
}

/// Switch the relay rule of `target` on or off.
pub(super) fn switch(
	document: &mut ConfigDocument,
	config: &Config,
	target: &Target,
	enabled: bool,
) -> Result<(), ResourceError> {
	let target = check_target(target)?;
	find(config, &target).map_err(ResourceError::refused)?;
	let value = (!enabled).then(|| Value::from(false));
	document.upsert_where(
		"transport",
		&|table| target.matches_table(table) && is_relay(table),
		&[("enabled", value)],
	)?;
	Ok(())
}

fn capitalize(text: &str) -> String {
	let mut chars = text.chars();
	chars
		.next()
		.map(|first| first.to_uppercase().chain(chars).collect())
		.unwrap_or_default()
}
