//! Bloom filters over the trigrams of one message.
//!
//! A filter is sized at 10 bits for each distinct trigram, rounded up to whole
//! bytes, and kept between 64 bytes and 64 KiB. Each trigram sets seven bits,
//! chosen by double hashing from an HMAC of the trigram under a key derived
//! from the account's storage key, so the filter does not show which trigrams
//! a message holds. A filter answers "maybe" or "no": a "no" is never wrong.

use ring::hmac;

use super::Trigram;

/// Bits set for each trigram.
const HASHES: u64 = 7;
/// Bits allotted to each distinct trigram.
const BITS_PER_GRAM: usize = 10;
/// The smallest filter, in bytes.
pub(super) const MIN_BYTES: usize = 64;
/// The largest filter, in bytes. A message past it is kept without a filter.
pub(super) const MAX_BYTES: usize = 64 * 1024;

/// The two base hashes of one trigram. The bit positions in a filter of any
/// size follow from them, so a search computes them once per trigram, not
/// once per message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Probe {
	first: u64,
	second: u64,
}

/// The probe of `gram` under `key`: one HMAC.
pub(super) fn probe(gram: &Trigram, key: &hmac::Key) -> Probe {
	let mut text = [0u8; 12];
	let mut len = 0;
	for ch in gram {
		len += ch.encode_utf8(&mut text[len..]).len();
	}
	let tag = hmac::sign(key, &text[..len]);
	let digest = tag.as_ref();
	let mut first = [0u8; 8];
	let mut second = [0u8; 8];
	first.copy_from_slice(&digest[0..8]);
	second.copy_from_slice(&digest[8..16]);
	Probe {
		first: u64::from_le_bytes(first),
		// An odd step visits every position when the size is a power of two.
		second: u64::from_le_bytes(second) | 1,
	}
}

/// The filter of `grams`, or `None` when it would pass [`MAX_BYTES`].
pub(super) fn build(mut distinct: Vec<Trigram>, key: &hmac::Key) -> Option<Vec<u8>> {
	distinct.sort_unstable();
	distinct.dedup();
	let bytes = (distinct.len() * BITS_PER_GRAM).div_ceil(8).max(MIN_BYTES);
	if bytes > MAX_BYTES {
		return None;
	}
	let bits = bytes * 8;
	let mut out = vec![0u8; bytes];
	for gram in &distinct {
		for position in positions(probe(gram, key), bits) {
			out[position / 8] |= 1 << (position % 8);
		}
	}
	Some(out)
}

/// Whether `filter` may hold every trigram of `probes`. `false` is certain;
/// `true` may be a false positive, which the scan that follows removes.
pub(super) fn may_contain(filter: &[u8], probes: &[Probe]) -> bool {
	let bits = filter.len() * 8;
	if bits == 0 {
		return false;
	}
	probes.iter().all(|probe| {
		positions(*probe, bits).all(|position| filter[position / 8] & (1 << (position % 8)) != 0)
	})
}

/// The seven bit positions of a probe in a filter of `bits` bits.
fn positions(probe: Probe, bits: usize) -> impl Iterator<Item = usize> {
	let modulus = bits as u64;
	(0..HASHES)
		.map(move |i| (probe.first.wrapping_add(i.wrapping_mul(probe.second)) % modulus) as usize)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn key() -> hmac::Key {
		hmac::Key::new(hmac::HMAC_SHA256, &[7u8; 32])
	}

	fn grams(text: &str) -> Vec<Trigram> {
		crate::search::trigrams(text)
	}

	/// A small deterministic generator, so the property test is repeatable.
	fn next(state: &mut u64) -> u64 {
		*state ^= *state << 13;
		*state ^= *state >> 7;
		*state ^= *state << 17;
		*state
	}

	#[test]
	fn no_false_negatives_over_random_texts() {
		let alphabet: Vec<char> = "abcdeéßü中文 日本語 xyz0123".chars().collect();
		let mut state = 0x9e37_79b9_7f4a_7c15u64;
		for _ in 0..300 {
			let length = 3 + (next(&mut state) % 400) as usize;
			let text: String = (0..length)
				.map(|_| alphabet[(next(&mut state) % alphabet.len() as u64) as usize])
				.collect();
			let all = grams(&text);
			let Some(filter) = build(all, &key()) else {
				continue;
			};
			let key = key();
			let start = (next(&mut state) % length as u64) as usize;
			let end = (start + 3 + (next(&mut state) % 6) as usize).min(length);
			let needle: String = text.chars().skip(start).take(end - start).collect();
			let probes: Vec<Probe> = grams(&needle)
				.iter()
				.map(|gram| probe(gram, &key))
				.collect();
			assert!(may_contain(&filter, &probes), "false negative in {text:?}");
		}
	}

	#[test]
	fn a_filter_is_at_least_64_bytes_and_one_past_64_kib_is_refused() {
		let small = build(grams("abc"), &key()).unwrap_or_default();
		assert_eq!(small.len(), MIN_BYTES);
		let mut state = 1u64;
		let huge: String = (0..60_000)
			.map(|_| char::from_u32(0x4e00 + (next(&mut state) % 20_000) as u32).unwrap_or('字'))
			.collect();
		assert!(build(grams(&huge), &key()).is_none());
	}
}
