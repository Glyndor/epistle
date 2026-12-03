//! `epistle alias rules allow-from|deny-from|clear`: who may write to an
//! alias (see [`crate::address_rules`]). The change goes through
//! [`crate::aliases::edit`] like every other change to the alias state, so
//! `--dry-run` prints the diff of the state file and `--json` the result.
//!
//! An alias only receives mail: it has the two lists about senders, and the
//! lists about recipients belong to accounts. They apply besides the rules of
//! each member account.

use clap::{Args, Subcommand};

use crate::address_rules::RuleList;
use crate::aliases::Change;
use crate::aliases::edit::RulesEdit;

/// The arguments of `alias rules allow-from` and `alias rules deny-from`.
#[derive(Debug, Args)]
pub struct EntriesArgs {
	/// The alias address.
	#[arg(value_name = "ADDRESS")]
	pub address: String,
	/// Addresses (`user@example.com`), domains (`example.com`, that domain only)
	/// or subdomains (`*.example.com`).
	#[arg(value_name = "ADDR|DOMAIN", required = true, num_args = 1..)]
	pub entries: Vec<String>,
	/// Take the entries off the list instead of adding them.
	#[arg(long)]
	pub remove: bool,
}

/// Sub-action on `epistle alias rules`.
#[derive(Debug, Args)]
pub struct RulesArgs {
	/// The rules action.
	#[command(subcommand)]
	pub action: RulesSubcommand,
}

/// What `epistle alias rules` does.
#[derive(Debug, Subcommand)]
pub enum RulesSubcommand {
	/// Accept mail to the alias only from these senders.
	///
	/// An empty list accepts everybody. A sender on the list must also have
	/// passed SPF or DKIM, or be a local account that signed in.
	AllowFrom(EntriesArgs),
	/// Refuse mail to the alias from these senders.
	///
	/// A deny entry wins over an allow entry.
	DenyFrom(EntriesArgs),
	/// Empty the lists of the alias: both, or the one given by `--list`.
	Clear {
		/// The alias address.
		#[arg(value_name = "ADDRESS")]
		address: String,
		/// Only this list: `allow-from` or `deny-from`.
		#[arg(long, value_name = "LIST", value_parser = parse_list)]
		list: Option<RuleList>,
	},
}

/// Read the name of one of the two lists an alias has.
fn parse_list(text: &str) -> Result<RuleList, String> {
	match RuleList::parse(text) {
		Some(list @ (RuleList::AllowFrom | RuleList::DenyFrom)) => Ok(list),
		_ => Err(format!(
			"expected `allow-from` or `deny-from`, got {text:?}"
		)),
	}
}

/// The alias the action is about, the change it makes and the words the
/// report uses for it.
pub(super) fn change_of(action: RulesSubcommand) -> (String, Change, &'static str) {
	let entries = |list, args: EntriesArgs| {
		let address = args.address;
		let edit = if args.remove {
			RulesEdit::Remove {
				list,
				entries: args.entries,
			}
		} else {
			RulesEdit::Add {
				list,
				entries: args.entries,
			}
		};
		(
			address.clone(),
			Change::Rules { address, edit },
			"rules changed",
		)
	};
	match action {
		RulesSubcommand::AllowFrom(args) => entries(RuleList::AllowFrom, args),
		RulesSubcommand::DenyFrom(args) => entries(RuleList::DenyFrom, args),
		RulesSubcommand::Clear { address, list } => (
			address.clone(),
			Change::Rules {
				address,
				edit: RulesEdit::Clear { list },
			},
			"rules cleared",
		),
	}
}
