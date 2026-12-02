//! Which part of the server a `serve` process runs.
//!
//! One process runs everything unless the stack splits the certificate work
//! into a container of its own (`docs/operations/container-split.md`). Then
//! `mail` runs with `--role mail`, keeps the listeners and reads its
//! certificate from disk, and `certs` runs with `--role certs`, holds the DNS
//! credential and the ACME account key, and listens on nothing.

/// The part of the server one `serve` process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ServeRole {
	/// The listeners and the certificate renewal in one process.
	#[default]
	All,
	/// The listeners only. The certificate comes from `<data_dir>/acme` on
	/// disk, written by the certificates container, and this process holds
	/// no DNS credential and no ACME account key.
	Mail,
	/// Certificate renewal (ACME `dns-01` through the `[dns]` provider) and
	/// the TLSA refresh, with no listener.
	Certs,
}

impl ServeRole {
	/// Whether this process obtains certificates from the authority.
	pub fn renews_certificates(self) -> bool {
		matches!(self, ServeRole::All | ServeRole::Certs)
	}

	/// Whether this process may use the DNS provider credential.
	pub fn writes_dns(self) -> bool {
		matches!(self, ServeRole::All | ServeRole::Certs)
	}

	/// The value written after `--role`.
	pub fn as_str(self) -> &'static str {
		match self {
			ServeRole::All => "all",
			ServeRole::Mail => "mail",
			ServeRole::Certs => "certs",
		}
	}
}

use super::tasks;
use crate::config::Config;

/// The tables of the configuration the certificates role never reads: the
/// accounts and their password hashes, the API token hash, the OAuth
/// configuration, the storage key and the DKIM key paths. Their validation
/// opens files that container does not mount (the `[database]` password, the
/// OAuth signing key), and giving it those tables would hand it credentials
/// it does not use.
const NOT_FOR_CERTS: [&str; 6] = ["database", "accounts", "api", "storage", "oauth", "dkim"];

/// Load the configuration `role` runs with: strictly, as every command that
/// acts on the data does, and for the certificates role without the tables
/// it never reads.
pub fn load(path: &std::path::Path, role: ServeRole) -> Result<Config, crate::config::ConfigError> {
	match role {
		ServeRole::Certs => Config::load_without(path, &NOT_FOR_CERTS),
		ServeRole::All | ServeRole::Mail => Config::load(path),
	}
}

/// Where the DKIM rotations write their records in this role.
///
/// The certificates container holds the DNS credential, so the `mail` role
/// holds none: its rotations publish through the hand-off the other
/// container serves, and the keys stay where they are.
pub(super) fn dns_write_for_role(role: ServeRole, data_dir: &std::path::Path) -> tasks::DnsWrite {
	match role {
		ServeRole::All => tasks::DnsWrite::Direct,
		ServeRole::Mail => tasks::DnsWrite::Handoff(crate::dns::handoff::dir(data_dir)),
		ServeRole::Certs => tasks::DnsWrite::Direct,
	}
}
