//! Which commands run as the service account.
//!
//! Run as root, a stateful command re-executes itself as the service account
//! before touching anything, so files it writes keep the owner the server
//! expects. The match is exhaustive: a new command must be classified here.

use super::Command;

impl Command {
	pub(super) fn requires_service_user(&self) -> bool {
		// Explicit arms keep new stateful commands from silently running as root.
		match self {
			// Rollback replaces /usr/bin/epistle as root and runs its
			// database half as the account itself.
			Command::Stack {
				action: super::stack::StackCli::Rollback { .. },
				..
			} => false,
			// A bundle check reads only the bundle: anyone may run it.
			Command::Evidence {
				action: super::evidence::EvidenceCli::Check { .. },
				..
			} => false,
			// A new key pair and a check of an archive on stdin touch nothing
			// of the server, and use files only the caller may be able to
			// read or write.
			Command::Backup {
				action:
					Some(super::backup::BackupCli::Keygen { .. } | super::backup::BackupCli::Verify { .. }),
				..
			} => false,
			// The rotation writes the stores and the configuration; the
			// listing (`--dry-run`) writes nothing.
			Command::Rotate {
				all: true,
				dry_run: false,
				..
			}
			| Command::Rotate {
				accounts_only: true,
				dry_run: false,
				..
			} => true,
			Command::Init { .. }
			| Command::Stack { .. }
			| Command::Db { .. }
			| Command::Service { .. }
			| Command::Limits { .. }
			| Command::Search { .. }
			| Command::Status { .. }
			| Command::Check { .. }
			| Command::Audit { .. }
			| Command::Relay { .. }
			| Command::Secret { .. }
			| Command::Dns { .. }
			| Command::Storage { .. }
			| Command::Srs { .. }
			// Reads the published ports through podup, whose rootless
			// containers only the service account sees.
			| Command::Probe { .. }
			// Reads the panel's files in the secrets directory, which only the
			// service account can open.
			| Command::Panel { .. }
			| Command::Webhook { .. }
			// Writes the state of the check under the data directory.
			| Command::Updates { .. }
			| Command::Alert { .. }
			| Command::Antispam { .. }
			| Command::Attachments { .. }
			| Command::Alias { .. }
			| Command::Domain { .. }
			| Command::ConfigCheck { .. }
			| Command::Export { .. }
			| Command::Import { .. }
			| Command::Migrate(_)
			| Command::Backup { .. }
			| Command::Restore { .. }
			| Command::Verify { .. }
			| Command::VerifyDns { .. }
			| Command::DnsRecords { .. }
			| Command::Mobileconfig { .. }
			| Command::SrvRecords { .. }
			| Command::Autoconfig { .. }
			| Command::Autodiscover { .. }
			| Command::Suppression { .. }
			| Command::ReportAbuse { .. }
			| Command::Account { .. }
			// Every flat alias reaches a stateful account-side handler.
			| Command::Legacy(_)
			| Command::Queue { .. }
			| Command::Warmup { .. }
			| Command::Deliverability { .. }
			| Command::Delivery { .. }
			| Command::Ban { .. }
			| Command::Learning { .. }
			| Command::Evidence { .. }
			| Command::Masked { .. }
			| Command::AppPassword { .. }
			| Command::Archive { .. }
			| Command::Dkim { .. }
			| Command::Tls { .. }
			| Command::ApiKey { .. }
			| Command::Reports { .. } => true,
			Command::Serve { .. }
			| Command::MtaStsServe { .. }
			| Command::DkimKeygen { .. }
			| Command::StorageKeygen { .. }
			| Command::OauthKeygen { .. }
			| Command::TokenHash { .. }
			| Command::Rotate { .. }
			| Command::Local { .. }
			| Command::Completions { .. }
			| Command::MoveSubids(_)
			| Command::Manpages { .. } => false,
		}
	}
}
