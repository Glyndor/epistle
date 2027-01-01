//! Encrypted backup archives.
//!
//! An encrypted archive is the compressed tar of a plain one, sealed in
//! chunks:
//!
//! - eight bytes of magic: seven that say a sealed archive, and one with
//!   the format version, so an archive of a newer format is refused by name;
//! - the fingerprint of the recipient: the first eight bytes of the SHA-256
//!   of its two public keys;
//! - the archive key, random for each archive, wrapped for the recipient:
//!   an ephemeral X25519 public key, an ML-KEM-768 ciphertext and the key
//!   sealed with AES-256-GCM under a key and a nonce that HKDF-SHA256 derives
//!   from both shared secrets, with everything public in the info, so
//!   breaking one of the two key agreements is not enough to open the
//!   archive; the magic and the fingerprint are its associated data;
//! - the chunks: 1 MiB of plaintext each, the last one of at most that much,
//!   sealed with AES-256-GCM. The number of the chunk and whether it is the
//!   last one are in the nonce and the associated data, so a chunk that is
//!   changed, moved, repeated, appended or cut off is refused.
//!
//! The fingerprint is there so that a wrong identity is told apart from a
//! damaged archive, and an operator with several identities learns which one
//! to fetch. It is public and opens nothing. What it gives away is that two
//! archives were made for the same recipient, to somebody who already holds
//! both. It needs no authentication of its own: an identity goes on only when
//! the one in the header equals its own, so a changed one is refused.
//!
//! `keys` holds the two key files and the wrapping, `stream` the chunks.

pub(in crate::cli) mod key_guard;
mod keys;
mod stream;

pub(in crate::cli) use keys::{Identity, Recipient, keygen};
pub(in crate::cli::backup) use stream::SealWriter;
pub(in crate::cli) use stream::{Opened, check_header, open};

#[cfg(test)]
mod tests;
