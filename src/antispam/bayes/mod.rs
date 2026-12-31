//! Bayesian content classification (Graham's "A Plan for Spam").
//!
//! This module is the pure core: tokenization and probability math. The token
//! corpus (per-token ham/spam counts) is stored and trained elsewhere; here we
//! only turn counts into a spam probability for a message. Keeping it pure
//! makes the classifier fully unit-testable without a database.

use std::collections::{BinaryHeap, HashSet};

pub(crate) mod segment;
#[cfg(test)]
use segment::MAX_TOKEN_LEN;

/// How many of the most-interesting tokens feed the combined score.
const SIGNIFICANT_TOKENS: usize = 15;

/// Ham/spam occurrence counts for one token across the trained corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenCounts {
	/// Number of distinct ham messages in which the token appeared at least
	/// once during training.
	pub ham: u64,
	/// Number of distinct spam messages in which the token appeared at least
	/// once during training.
	pub spam: u64,
}

/// Message totals of the trained corpus, used to normalize token counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Corpus {
	/// Total ham messages the corpus was trained on. Floored at 1 inside
	/// `token_probability` so a fresh corpus cannot divide by zero.
	pub ham_messages: u64,
	/// Total spam messages the corpus was trained on. Floored at 1 inside
	/// `token_probability` so a fresh corpus cannot divide by zero.
	pub spam_messages: u64,
}

/// Split text into lowercased, deduplicated tokens (see `segment` for how the
/// text is cut). Counting a token once per message matches Graham's training
/// model.
pub fn tokenize(text: &str) -> Vec<String> {
	tokenize_bounded(text, usize::MAX)
}

/// [`tokenize`] that stops after `max_tokens` distinct tokens, in order of
/// appearance. The scan ends there too, so the work and the memory are
/// bounded by `max_tokens` however much text there is, which a trainer fed
/// by remote senders needs.
pub fn tokenize_bounded(text: &str, max_tokens: usize) -> Vec<String> {
	let mut seen = HashSet::new();
	let mut tokens = Vec::new();
	if max_tokens == 0 {
		return tokens;
	}
	segment::for_each_token(text, |token| {
		if seen.insert(token.clone()) {
			tokens.push(token);
		}
		tokens.len() < max_tokens
	});
	tokens
}

/// A keyed fingerprint of a token, by which [`sample_tokens`] ranks them.
pub type TokenTag = [u8; 32];

/// The `cap` distinct tokens of `text` with the smallest `tag_of`, smallest
/// first.
///
/// This is how a message with more distinct tokens than the cap is cut down.
/// Taking the first ones would let whoever writes the message choose what is
/// looked at by putting filler in front; ranking by a keyed hash of the token
/// leaves no position to exploit, and the selection depends on the set of
/// tokens, not on their order or how often they repeat. The scan keeps `cap`
/// entries at most, however long the text is.
pub fn sample_tokens<F>(text: &str, cap: usize, tag_of: F) -> Vec<String>
where
	F: Fn(&str) -> TokenTag,
{
	sample_tokens_without(text, cap, tag_of, &HashSet::new())
}

/// [`sample_tokens`] that leaves out the tokens in `exclude`, which the
/// caller already has.
pub fn sample_tokens_without<F>(
	text: &str,
	cap: usize,
	tag_of: F,
	exclude: &HashSet<String>,
) -> Vec<String>
where
	F: Fn(&str) -> TokenTag,
{
	if cap == 0 {
		return Vec::new();
	}
	// A max-heap on the tag: the root is the worst token kept so far.
	let mut kept: BinaryHeap<(TokenTag, String)> = BinaryHeap::with_capacity(cap + 1);
	let mut tags: HashSet<TokenTag> = HashSet::with_capacity(cap + 1);
	segment::for_each_token(text, |token| {
		if exclude.contains(&token) {
			return true;
		}
		let tag = tag_of(&token);
		if tags.contains(&tag) {
			return true;
		}
		if kept.len() < cap {
			tags.insert(tag);
			kept.push((tag, token));
		} else if kept.peek().is_some_and(|(worst, _)| tag < *worst) {
			if let Some((evicted, _)) = kept.pop() {
				tags.remove(&evicted);
			}
			tags.insert(tag);
			kept.push((tag, token));
		}
		true
	});
	kept.into_sorted_vec()
		.into_iter()
		.map(|(_, token)| token)
		.collect()
}

/// The last `n` distinct tokens of `text`, in order of appearance.
pub fn last_tokens(text: &str, n: usize) -> Vec<String> {
	let mut all = Vec::new();
	segment::for_each_token(text, |token| {
		all.push(token);
		true
	});
	let mut seen = HashSet::new();
	let mut tokens = Vec::new();
	for token in all.into_iter().rev() {
		if tokens.len() >= n {
			break;
		}
		if seen.insert(token.clone()) {
			tokens.push(token);
		}
	}
	tokens.reverse();
	tokens
}

/// The probability a message is spam given a single token's corpus counts
/// (Graham). Ham counts are doubled to bias against false positives; rare and
/// unseen tokens are pulled toward a neutral 0.4. Result is clamped to
/// `[0.01, 0.99]` so no single token dominates.
pub fn token_probability(counts: TokenCounts, corpus: Corpus) -> f64 {
	// Too little training data for this token: neutral-ish prior.
	if counts.ham + counts.spam < 5 {
		return 0.4;
	}
	let ngood = corpus.ham_messages.max(1) as f64;
	let nbad = corpus.spam_messages.max(1) as f64;
	let g = (2 * counts.ham) as f64 / ngood;
	let b = counts.spam as f64 / nbad;
	let prob = b / (g + b);
	prob.clamp(0.01, 0.99)
}

/// The `SIGNIFICANT_TOKENS` tokens whose probability is farthest from
/// neutral, most telling first, each with that probability. They alone decide
/// the score [`classify`] gives.
pub fn significant<F>(tokens: &[String], counts_of: F, corpus: Corpus) -> Vec<(&str, f64)>
where
	F: Fn(&str) -> TokenCounts,
{
	let mut probs: Vec<(&str, f64)> = tokens
		.iter()
		.map(|t| (t.as_str(), token_probability(counts_of(t), corpus)))
		.collect();
	// Most interesting first: largest distance from 0.5.
	probs.sort_by(|a, b| {
		(b.1 - 0.5)
			.abs()
			.partial_cmp(&(a.1 - 0.5).abs())
			.expect("finite probabilities")
	});
	probs.truncate(SIGNIFICANT_TOKENS);
	probs
}

/// Combine token probabilities into a single spam score in `[0, 1]`, using the
/// [`significant`] tokens (Graham's combining rule). With no usable tokens the
/// score is a neutral 0.5.
pub fn classify<F>(tokens: &[String], counts_of: F, corpus: Corpus) -> f64
where
	F: Fn(&str) -> TokenCounts,
{
	let probs = significant(tokens, counts_of, corpus);
	if probs.is_empty() {
		return 0.5;
	}
	let prod: f64 = probs.iter().map(|(_, p)| p).product();
	let inv: f64 = probs.iter().map(|(_, p)| 1.0 - p).product();
	prod / (prod + inv)
}

#[cfg(test)]
mod tests;
