//! The actions of `epistle backup`. Without one it writes an archive, as
//! `create` does.

use std::path::PathBuf;

use clap::Subcommand;

/// What `epistle backup` is asked to do.
#[derive(Debug, Subcommand)]
pub enum BackupCli {
	/// Write the archive to stdout.
	Create {
		/// Encrypt the archive for the recipient in this file, the `.pub` one
		/// `backup keygen` writes. Overrides `[backup] encrypt_to`.
		#[arg(long, value_name = "FILE")]
		encrypt_to: Option<PathBuf>,
	},
	/// Write a new key pair for encrypted archives.
	///
	/// The private identity goes to `--out` (mode 0600) and the public
	/// recipient to the same path with `.pub` added. Take the identity off the
	/// server: whoever holds it reads every archive made for it, and if it is
	/// lost none of them can be restored.
	Keygen {
		/// Where to write the private identity. Existing files are refused.
		#[arg(long, value_name = "FILE")]
		out: PathBuf,
		/// Print the result as one JSON object on stdout.
		#[arg(long)]
		json: bool,
	},
	/// Read an archive on stdin to its end and report whether it is whole.
	///
	/// Writes nothing and touches neither the data directory nor the database.
	Verify {
		/// The private identity of an encrypted archive.
		#[arg(long, value_name = "FILE")]
		identity: Option<PathBuf>,
		/// Print the result as one JSON object on stdout.
		#[arg(long)]
		json: bool,
	},
}
