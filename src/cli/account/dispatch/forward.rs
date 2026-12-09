//! `epistle account forward …`: the dispatcher over the forward-target
//! mutators.

use std::path::Path;
use std::process::ExitCode;

use crate::cli::account::{
	ForwardArgs, ForwardSubcommand, forward_add_with_store, forward_list,
	forward_remove_with_store, prepare,
};
use crate::config::Config;
use crate::directory_store::AccountStore;

/// Run `epistle account forward …` against the dynamic store. The
/// mutator refuses a static account so a typo cannot land on disk;
/// refusing up front keeps the prepare/store sequence identical to the
/// rest of the umbrella.
pub(in crate::cli::account) fn dispatch_forward(
	args: ForwardArgs,
	config_path: &Path,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let store = match prepare(config_path, dynamic_name(&args.action)) {
		Ok(store) => store,
		Err(code) => return code,
	};
	match args.action {
		ForwardSubcommand::List { name, json: leaf } if leaf || json => {
			crate::cli::account::json::forwards(&store, &name, out)
		}
		ForwardSubcommand::List { name, .. } => forward_list(&store, &name, out),
		ForwardSubcommand::Add { name, address } => {
			// Delivery rewrites a forwarded envelope sender with SRS only
			// when the forwarding account's own domain has a secret to sign
			// with: the server-wide `srs_secret`, or a `[[srs_domain]]` of
			// its own. Without one the copy keeps the original sender, the
			// next hop checks SPF against the original sender's domain and
			// a `-all` domain rejects the copy. The config loader refuses
			// a static forward for the same reason.
			if let Some(refusal) = forward_refusal(&store, &name, config_path) {
				return crate::cli::exit::policy(refusal);
			}
			forward_add_with_store(&store, &name, &address, out, json)
		}
		ForwardSubcommand::Remove { name, address } => {
			forward_remove_with_store(&store, &name, &address, out, json)
		}
	}
}

/// The account name from any forward sub-action. The dispatcher above
/// uses it as the canonical "is this a static account" check before
/// running any mutator.
fn dynamic_name(action: &ForwardSubcommand) -> &str {
	match action {
		ForwardSubcommand::List { name, .. }
		| ForwardSubcommand::Add { name, .. }
		| ForwardSubcommand::Remove { name, .. } => name,
	}
}

/// The refusal a forward for `name` gets when the account's own domain
/// has no secret to sign the rewritten sender with, or `None` when it
/// has one. A configuration that cannot be read refuses nothing: the
/// check does not judge what it cannot see.
fn forward_refusal(store: &AccountStore, name: &str, config_path: &Path) -> Option<String> {
	let config = Config::load(config_path).ok()?;
	let reason = account_domains(store, name)
		.into_iter()
		.find_map(|domain| config.srs_forward_refusal(&domain))?;
	Some(format!("account {name} forward: {reason}"))
}

/// The domains the account `name` receives mail for: the domains of the
/// addresses it holds, and the domains it catches all of. A delivery to
/// any of them forwards with the domain of the address it was delivered
/// to, so each one of them needs a secret to sign the rewritten sender
/// with.
fn account_domains(store: &AccountStore, name: &str) -> Vec<String> {
	store
		.dynamic(name)
		.map(|account| {
			account
				.addresses
				.into_iter()
				.filter_map(|address| {
					address
						.rsplit_once('@')
						.map(|(_, domain)| domain.to_string())
				})
				.chain(account.catch_all)
				.collect()
		})
		.unwrap_or_default()
}
