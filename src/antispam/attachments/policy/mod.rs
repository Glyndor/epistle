//! What the server does with an inspection: the `[attachments]` policy
//! turned into one action per message.
//!
//! Every reason maps to an action. Dangerous content follows `mode`;
//! macros and encrypted archives follow their own setting, never above
//! `mode`, and so does `ambiguous-archive`: only a simple, consistent zip
//! is judged by its names. What could not be inspected or reads two ways
//! (`scan-limit`, `ambiguous-mime`, `unreadable-archive`,
//! `nested-archive`) is at least
//! flagged and quarantined when `mode` quarantines, but never rejected on
//! its own: a large or odd message is not proof of a disguise.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod content_type;
mod overlay;
mod type_list;

pub use overlay::Overlay;

use super::gate::{Gate, Permit};
use super::rules::{Extensions, Reason, name_ends_in};
use super::{Budget, PartReport, Report, inspect};
use crate::config::{AttachmentMode, Attachments, ContentAction};
use type_list::TypeList;

/// The header that carries the reason codes.
pub const WARNING_HEADER: &str = "X-Epistle-Attachment-Warning";

/// How long one inspection may run before what is left is a scan-limit.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// What happens to the message, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
	/// Deliver as is.
	Deliver,
	/// Deliver with the warning header.
	Flag,
	/// Deliver to Rejects with the warning header.
	Quarantine,
	/// Refuse during SMTP.
	Reject,
}

/// The outcome for one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
	/// The strongest action any reason asked for.
	pub action: Action,
	/// The reasons that asked for an action, sorted.
	pub reasons: Vec<Reason>,
}

impl Decision {
	/// The warning header line, CRLF-terminated, or `None` when there is
	/// nothing to say. Only reason codes go in: no file name or other text
	/// from the message.
	pub fn header(&self) -> Option<String> {
		if self.reasons.is_empty() {
			return None;
		}
		let codes: Vec<&str> = self.reasons.iter().map(|reason| reason.code()).collect();
		Some(format!("{WARNING_HEADER}: {}\r\n", codes.join(", ")))
	}

	/// Remove any warning header the sender wrote, then add ours. Whatever
	/// arrives in the message is the sender's claim; only the server's own
	/// inspection may speak in this header.
	pub fn stamp(&self, data: &mut Vec<u8>) {
		crate::smtp::trace::strip_headers_in_place(data, &[WARNING_HEADER]);
		if let Some(header) = self.header() {
			let mut stamped = Vec::with_capacity(header.len() + data.len());
			stamped.extend_from_slice(header.as_bytes());
			stamped.append(data);
			*data = stamped;
		}
	}
}

/// The configured policy.
#[derive(Clone, Debug)]
pub struct Policy {
	mode: AttachmentMode,
	macros: ContentAction,
	encrypted_archives: ContentAction,
	extensions: Extensions,
	/// Largest single attachment, decoded, and the declared MIME types that
	/// are a finding; both from `[attachments]`.
	max_attachment_bytes: Option<u64>,
	block_mime_types: TypeList,
	/// The allow lists of `[attachments]`; empty restricts nothing.
	allow_mime_types: TypeList,
	allow_only_extensions: BTreeSet<String>,
	max_decoded: usize,
	timeout: Duration,
	/// Caps on concurrent inbound inspections, total and per client.
	/// Shared by every listener that holds this policy.
	inbound: Arc<Gate>,
	/// Called at the start of every inspection, so a test can make one
	/// panic or block.
	#[cfg(test)]
	check_hook: Option<CheckHook>,
}

/// A test's hook, owned by the policy it was given to, so two tests never
/// share the state behind it.
#[cfg(test)]
#[derive(Clone)]
struct CheckHook(Arc<dyn Fn() + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for CheckHook {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter.write_str("CheckHook")
	}
}

impl Policy {
	/// The policy for `section`, or `None` when `mode = "off"`. `max_decoded`
	/// is the message size limit: no message can decode to more.
	pub fn from_config(section: &Attachments, max_decoded: usize) -> Option<Self> {
		if section.mode == AttachmentMode::Off {
			return None;
		}
		let normalise = |list: &[String]| -> Vec<String> {
			list.iter()
				.map(|value| crate::config::normalise_extension(value))
				.collect()
		};
		Some(Self {
			mode: section.mode,
			macros: section.macros,
			encrypted_archives: section.encrypted_archives,
			extensions: Extensions::new(
				&normalise(&section.block_extensions),
				&normalise(&section.allow_extensions),
			),
			max_attachment_bytes: section.max_attachment_bytes,
			block_mime_types: TypeList::new(&section.block_mime_types),
			allow_mime_types: TypeList::new(&section.allow_mime_types),
			allow_only_extensions: normalise(&section.allow_only_extensions)
				.into_iter()
				.collect(),
			max_decoded,
			timeout: DEFAULT_TIMEOUT,
			inbound: Gate::with_defaults(),
			#[cfg(test)]
			check_hook: None,
		})
	}

	/// How long one inspection may run.
	pub fn timeout(&self) -> Duration {
		self.timeout
	}

	/// Whether any finding can quarantine or refuse a message. Under
	/// `mode = "flag"` none can: every finding is a header at most.
	pub fn can_refuse(&self) -> bool {
		mode_action(self.mode) >= Action::Quarantine
	}

	/// Admit one inbound inspection for the client at `peer`, or `None`
	/// when the server or that client is at its cap. A client is its IPv4
	/// address or the /64 of its IPv6 one; mail with no known peer shares
	/// one slot count.
	pub(crate) fn admit_inbound(&self, peer: Option<IpAddr>) -> Option<Permit> {
		let client = peer
			.map(|ip| crate::smtp::per_ip::client_key(ip).to_string())
			.unwrap_or_default();
		self.inbound.try_enter(&client)
	}

	/// Replace the inbound caps.
	#[cfg(test)]
	pub(crate) fn with_inbound_caps(mut self, global: usize, per_client: usize) -> Self {
		self.inbound = Gate::new(global, per_client);
		self
	}

	/// Run `hook` at the start of every inspection.
	#[cfg(test)]
	pub(crate) fn with_check_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
		self.check_hook = Some(CheckHook(Arc::new(hook)));
		self
	}

	/// Replace the inspection deadline.
	pub fn with_timeout(mut self, timeout: Duration) -> Self {
		self.timeout = timeout;
		self
	}

	/// Inspect `raw` and decide.
	pub fn check(&self, raw: &[u8]) -> (Report, Decision) {
		self.check_with(raw, &Overlay::default())
	}

	/// Inspect `raw` and decide, with the settings of the scopes of its
	/// recipients on top of the policy's own.
	pub fn check_with(&self, raw: &[u8], overlay: &Overlay) -> (Report, Decision) {
		#[cfg(test)]
		if let Some(CheckHook(hook)) = &self.check_hook {
			hook();
		}
		let scoped;
		let extensions = if overlay.block_extensions.is_empty() {
			&self.extensions
		} else {
			scoped = self.extensions.with_blocks(&overlay.block_extensions);
			&scoped
		};
		let deadline = Some(Instant::now() + self.timeout);
		let report = inspect(
			raw,
			extensions,
			Budget {
				max_decoded: self.max_decoded,
				deadline,
			},
		);
		let decision = self.decide_by(&report, overlay, deadline);
		(report, decision)
	}

	/// The action for every reason in `report`, and the strongest of them.
	pub fn decide(&self, report: &Report) -> Decision {
		self.decide_with(report, &Overlay::default())
	}

	/// [`Self::decide`] with the settings of `overlay` on top.
	pub fn decide_with(&self, report: &Report, overlay: &Overlay) -> Decision {
		self.decide_by(report, overlay, None)
	}

	/// [`Self::decide_with`], giving up on the type lists at `deadline`.
	fn decide_by(&self, report: &Report, overlay: &Overlay, deadline: Option<Instant>) -> Decision {
		let mut action = Action::Deliver;
		let mut reasons = report.reasons();
		reasons.extend(self.size_and_type_reasons(report, overlay, deadline));
		reasons.sort();
		reasons.dedup();
		let mut asked = Vec::new();
		for reason in reasons {
			let wanted = self.action_for(reason, overlay);
			if wanted > Action::Deliver {
				asked.push(reason);
				action = action.max(wanted);
			}
		}
		Decision {
			action,
			reasons: asked,
		}
	}

	/// The findings that need the policy's own settings: an attachment over
	/// the size cap, one declared as a blocked MIME type and one no allow
	/// list admits. The cap and the blocked types are the policy's and the
	/// overlay's together. Parts not reached by `deadline` while there are
	/// type lists to compare are a [`Reason::ScanLimit`].
	fn size_and_type_reasons(
		&self,
		report: &Report,
		overlay: &Overlay,
		deadline: Option<Instant>,
	) -> Vec<Reason> {
		let cap = match (self.max_attachment_bytes, overlay.max_attachment_bytes) {
			(Some(a), Some(b)) => Some(a.min(b)),
			(a, b) => a.or(b),
		};
		let scoped = TypeList::new(&overlay.block_mime_types);
		let listing = !self.block_mime_types.is_empty()
			|| !scoped.is_empty()
			|| !self.allow_mime_types.is_empty()
			|| !self.allow_only_extensions.is_empty();
		// Each distinct name is read once, however many parts carry it.
		let mut names = BTreeMap::new();
		let mut reasons = Vec::new();
		for part in &report.parts {
			if listing && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
				reasons.push(Reason::ScanLimit);
				break;
			}
			if cap.is_some_and(|cap| part.size as u64 > cap) {
				reasons.push(Reason::AttachmentTooLarge);
			}
			if part
				.declared_types
				.iter()
				.any(|kind| self.block_mime_types.matches(kind) || scoped.matches(kind))
			{
				reasons.push(Reason::BlockedMimeType);
			}
			if part.attachment && !part.protocol && !self.is_allowed_type(part, &mut names) {
				reasons.push(Reason::TypeNotAllowed);
			}
		}
		reasons
	}

	/// Whether every allow list the policy has admits `part`: all its declared
	/// types, the type its recognized content has, and all its names. Under a
	/// list of types, content that is not recognized passes only as a type no
	/// content is recognized by.
	fn is_allowed_type<'a>(
		&self,
		part: &'a PartReport,
		names: &mut BTreeMap<&'a str, bool>,
	) -> bool {
		let declared = if part.declared_types.is_empty() {
			std::slice::from_ref(&part.declared_type)
		} else {
			part.declared_types.as_slice()
		};
		let content = content_type::mime_types(part.real_type);
		let listed = |kind: &str| self.allow_mime_types.matches(kind);
		let types_admitted = self.allow_mime_types.is_empty()
			|| (declared.iter().all(|kind| listed(kind))
				&& if content.is_empty() {
					!declared
						.iter()
						.any(|kind| content_type::is_recognizable(kind))
				} else {
					content.iter().any(|kind| listed(kind))
				});
		let mut names_admitted = || {
			!part.names.is_empty()
				&& part.names.iter().all(|name| {
					*names.entry(name.as_str()).or_insert_with(|| {
						name_ends_in(name, |ext| self.allow_only_extensions.contains(ext))
					})
				})
		};
		types_admitted && (self.allow_only_extensions.is_empty() || names_admitted())
	}

	fn action_for(&self, reason: Reason, overlay: &Overlay) -> Action {
		let ceiling = mode_action(self.mode.max(overlay.mode.unwrap_or(self.mode)));
		let macros = self.macros.max(overlay.macros.unwrap_or(self.macros));
		let encrypted = self.encrypted_archives.max(
			overlay
				.encrypted_archives
				.unwrap_or(self.encrypted_archives),
		);
		match reason {
			Reason::Macro => content_action(macros).min(ceiling),
			Reason::EncryptedArchive => content_action(encrypted).min(ceiling),
			// Only a simple, consistent zip is judged by its names; one that
			// reads two ways is treated as dangerous.
			Reason::AmbiguousArchive | Reason::AmbiguousImage | Reason::ActiveImage => ceiling,
			Reason::ScanLimit
			| Reason::AmbiguousMime
			| Reason::UnreadableArchive
			| Reason::NestedArchive => ceiling.min(Action::Quarantine).max(Action::Flag),
			_ => ceiling,
		}
	}
}

fn mode_action(mode: AttachmentMode) -> Action {
	match mode {
		AttachmentMode::Off => Action::Deliver,
		AttachmentMode::Flag => Action::Flag,
		AttachmentMode::Quarantine => Action::Quarantine,
		AttachmentMode::Reject => Action::Reject,
	}
}

fn content_action(action: ContentAction) -> Action {
	match action {
		ContentAction::Allow => Action::Deliver,
		ContentAction::Flag => Action::Flag,
		ContentAction::Quarantine => Action::Quarantine,
	}
}

#[cfg(test)]
mod tests;
