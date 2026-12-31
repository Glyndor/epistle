//! How an old tally fades. A row halves every half-life, counted from its
//! last write. The database applies the same arithmetic when it writes a row
//! (see `observe.rs`), so a row read and a row written agree.

/// Seconds in a day.
const DAY_SECS: f64 = 86_400.0;

/// The factor a tally is multiplied by after `age_secs` without a write.
/// A half-life below one day is read as one day.
pub fn decay_factor(age_secs: f64, half_life_days: u32) -> f64 {
	let age = age_secs.max(0.0);
	let half_life = f64::from(half_life_days.max(1)) * DAY_SECS;
	0.5_f64.powf(age / half_life)
}

/// A tally after fading: whole observations, rounded to the nearest. A
/// moment of fading leaves a tally as it was, so a fresh observation is not
/// lost to the time it takes to write it.
pub fn decayed(count: i64, factor: f64) -> i64 {
	(count as f64 * factor).round() as i64
}
