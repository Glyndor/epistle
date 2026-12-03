//! The rules of one alias: who may write to it.

use super::super::collide::Known;
use super::super::{AliasError, Origin, RulesEdit};
use super::guard::find;
use super::invalid;
use crate::address_rules::RuleList;
use crate::aliases::file::AliasesFile;

/// Apply `edit` to the rules of the alias `address`.
///
/// An alias receives mail and never sends it, so only `allow_from` and
/// `deny_from` apply to it: the lists about recipients belong to accounts. A
/// change that leaves the rules as they were writes nothing.
pub(super) fn rules_edit(
	file: &mut AliasesFile,
	address: &str,
	edit: &RulesEdit,
	origin: &Origin,
	known: Option<&Known>,
) -> Result<(), AliasError> {
	let alias = find(file, address, origin, known)?;
	let mut next = alias.rules.clone();
	let lists = match edit {
		RulesEdit::Add { list, .. } | RulesEdit::Remove { list, .. } => vec![*list],
		RulesEdit::Clear { list } => list.iter().copied().collect(),
	};
	if let Some(list) = lists
		.into_iter()
		.find(|list| matches!(list, RuleList::AllowTo | RuleList::DenyTo))
	{
		return Err(invalid(format!(
			"alias {address} receives mail and does not send it, so it has no {} list",
			list.flag()
		)));
	}
	let result = match edit {
		RulesEdit::Add { list, entries } => next.add(*list, entries).map(drop),
		RulesEdit::Remove { list, entries } => next.remove(*list, entries).map(drop),
		RulesEdit::Clear { list: Some(list) } => {
			next.clear(*list);
			Ok(())
		}
		RulesEdit::Clear { list: None } => {
			next.clear_all();
			Ok(())
		}
	};
	result.map_err(|error| invalid(format!("alias {address}: {error}")))?;
	alias.rules = next;
	Ok(())
}
