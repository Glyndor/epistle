//! How the DKIM rotations reach DNS.
//!
//! Without the certificates container this process holds the `[dns]`
//! credential and writes the records itself. With it, this process holds no
//! credential at all: the records are written by the container that holds
//! it, and this one asks it to through the hand-off directory
//! (`crate::dns::handoff`).

use std::path::PathBuf;
use std::sync::Arc;

use crate::cli::serve::ServeRole;
use crate::config::Config;

/// A rotation that is ready to run and has not been started.
pub type Rotation = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Where the rotations write their records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cli) enum DnsWrite {
	/// This process holds the DNS credential and writes the records
	/// itself.
	Direct,
	/// This process holds no credential: the certificates container writes
	/// the records, and this one asks it to through the hand-off directory
	/// it serves.
	Handoff(PathBuf),
}

impl DnsWrite {
	/// How the rotations reach DNS in the installation `config` describes.
	///
	/// The compose file says which layout runs: with the certificates
	/// container in it, the DNS credential is in that container, and the
	/// records are published through the hand-off it serves. The same file
	/// `epistle status` reads.
	pub(in crate::cli) fn for_install(config: &crate::config::Config) -> DnsWrite {
		let compose = crate::cli::init::compose_file_path(&config.data_dir);
		match crate::cli::stack::certs::runs_certs(&compose) {
			Ok(true) => DnsWrite::Handoff(crate::dns::handoff::dir(&config.data_dir)),
			_ => DnsWrite::Direct,
		}
	}

	/// Whether this process holds the DNS credential and can publish a
	/// record by itself.
	///
	/// The question matters where the rotation decides whether a `[dns]`
	/// entry can publish for a domain: with the split on, the credential is
	/// in the other container, and asking this process for it would refuse
	/// every zone.
	pub(in crate::cli) fn holds_credential(&self) -> bool {
		matches!(self, DnsWrite::Direct)
	}
}

/// Where the DKIM rotations write their records in this role.
///
/// The certificates container holds the DNS credential, so the `mail` role
/// holds none: its rotations publish through the hand-off the other
/// container serves, and the keys stay where they are.
pub(in crate::cli::serve) fn dns_write_for_role(
	role: ServeRole,
	data_dir: &std::path::Path,
) -> DnsWrite {
	match role {
		ServeRole::All => DnsWrite::Direct,
		ServeRole::Mail => DnsWrite::Handoff(crate::dns::handoff::dir(data_dir)),
		ServeRole::Certs => DnsWrite::Direct,
	}
}

/// Make the shared-key and domain-key rotations of this server role, without
/// starting them. `serve` calls it before the privileges are dropped, so a
/// `[dns]` credential only root can read is read, as the other secrets are;
/// the rotations are started after the drop.
pub(in crate::cli::serve) fn prepare_rotations(
	config: &Config,
	role: ServeRole,
	dkim_signer: &Option<crate::dkim::ReloadableSigner>,
	domain_signers: &[crate::dkim::DomainSigner],
	webhook: Option<&Arc<crate::webhook::Webhook>>,
	live: &Arc<crate::editable::LiveConfig>,
) -> Vec<Rotation> {
	let mut rotations = Vec::new();
	if role.writes_dns() || config.dkim.is_some() {
		// The rotations publish their records through the provider this
		// process holds, or, with the certificates container on, through
		// the hand-off the other container serves: that one holds the DNS
		// credential, and this one holds the keys.
		let write = dns_write_for_role(role, &config.data_dir);
		rotations.extend(super::prepare_dkim_rotation(
			config,
			dkim_signer,
			webhook.map(Arc::clone),
			&write,
		));
		rotations.extend(super::prepare_domain_rotations(
			config,
			domain_signers,
			webhook.map(Arc::clone),
			&write,
			live,
		));
	}
	rotations
}
