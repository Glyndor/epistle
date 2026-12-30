//! Sender reputation: ham/spam tallies keyed by a verified identity.
//!
//! The engine consults reputation before heavier analysis: a sender we have
//! reliably accepted from before passes quickly, and one we have repeatedly
//! refused or quarantined for its content is treated with suspicion. Tallies
//! are stored in PostgreSQL. What counts, and when, is set out in
//! `docs/configuration.md`.
//!
//! Only a verified identity is judged or counted (see [`verified_domain`]).
//! A tally fades: each row halves every half-life, counted from its last
//! write, and the fading is computed when a row is read or written, so no
//! background job runs.

mod admin;
mod decay;
mod identity;
mod moves;
mod observe;
mod source;
#[cfg(test)]
mod tests;

pub use admin::{Entry, MAX_LIST, Removed, key_scope, list, reset, reset_if, senders_over, show};
pub use decay::{decay_factor, decayed};
pub use identity::{verified_domain, verified_on_arrival};
pub use moves::{MOVES_PER_ACCOUNT_DAY, MoveReputation, adjust_for_move};
use observe::add_tally;
pub use observe::{
	Outcome, SENDERS_PER_DOMAIN, domain_of, note_sender, observe, observe_in_background,
};
pub use source::{is_shared, source_network};

use sqlx::PgPool;

/// The half-life a tally fades by when the configuration names none.
pub const DEFAULT_HALF_LIFE_DAYS: u32 = 30;

/// The kind of identity a reputation row tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
	/// Reverse-DNS / EHLO host.
	Host,
	/// Organizational domain, or the domain of a verified signature.
	Domain,
	/// Full sender address, for a domain listed in `reputation_shared_domains`.
	Sender,
	/// Source IP literal.
	Ip,
}

impl Scope {
	/// The stable string stored in the `scope` column.
	fn as_str(self) -> &'static str {
		match self {
			Scope::Host => "host",
			Scope::Domain => "domain",
			Scope::Sender => "sender",
			Scope::Ip => "ip",
		}
	}
}

/// Accumulated ham/spam counts for one identity, faded to the moment they
/// were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReputationScore {
	/// Accepted observations recorded for this identity, faded.
	pub ham: i64,
	/// Refused or quarantined observations recorded for this identity, faded.
	pub spam: i64,
}

/// What reputation says about an identity, independent of storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
	/// Too little history to judge.
	Unknown,
	/// More accepted than rejected: let it pass quickly.
	Trusted,
	/// More rejected than accepted: scrutinize or reject.
	Suspect,
}

/// Minimum observations before reputation is meaningful.
const MIN_OBSERVATIONS: i64 = 3;

impl ReputationScore {
	/// Interpret the tallies. Pure: no storage, fully unit-testable.
	pub fn verdict(self) -> Verdict {
		self.verdict_with(MIN_OBSERVATIONS)
	}

	/// [`Self::verdict`] with the observations a judgement needs set by
	/// `min_observations`.
	pub fn verdict_with(self, min_observations: i64) -> Verdict {
		if self.ham + self.spam < min_observations {
			return Verdict::Unknown;
		}
		if self.spam > self.ham {
			Verdict::Suspect
		} else {
			Verdict::Trusted
		}
	}
}

/// What screening an inbound sender's reputation recommends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
	/// No bad history: accept normally.
	Allow,
	/// Bad history dominates: quarantine to Rejects.
	Reject,
	/// Little or no history: a first-time sender (candidate for slowdown).
	FirstTime,
}

/// Look up the tallies for `value`, faded to now, or `None` if it has no
/// history.
pub async fn lookup(
	pool: &PgPool,
	half_life_days: u32,
	scope: Scope,
	value: &str,
) -> Result<Option<ReputationScore>, sqlx::Error> {
	let query = sqlx::query!(
		"SELECT ham_count, spam_count, GREATEST(0, EXTRACT(EPOCH FROM (now() - last_seen)))::float8 AS \"age_secs!\" FROM reputation WHERE scope = $1 AND value = $2",
		scope.as_str(),
		value,
	)
	.fetch_optional(pool);
	let row = crate::antispam::deadline::bounded(crate::antispam::deadline::SHORT, query).await?;
	Ok(row.map(|row| {
		let factor = decay_factor(row.age_secs, half_life_days);
		ReputationScore {
			ham: decayed(row.ham_count, factor),
			spam: decayed(row.spam_count, factor),
		}
	}))
}

/// Screen `value` by looking up its reputation and mapping the verdict. A
/// lookup error yields `Allow`: a database hiccup must never block mail.
pub async fn screen_with(
	pool: &PgPool,
	half_life_days: u32,
	scope: Scope,
	value: &str,
	min_observations: i64,
) -> Screen {
	match lookup(pool, half_life_days, scope, value).await {
		Ok(Some(score)) => match score.verdict_with(min_observations) {
			Verdict::Suspect => Screen::Reject,
			Verdict::Trusted => Screen::Allow,
			Verdict::Unknown => Screen::FirstTime,
		},
		Ok(None) => Screen::FirstTime,
		Err(error) => {
			tracing::warn!(%error, "reputation lookup failed; allowing");
			Screen::Allow
		}
	}
}
