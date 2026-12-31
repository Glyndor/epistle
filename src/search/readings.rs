//! The text the index holds for a message. A filter only discards, so the text
//! holds every reading the IMAP scan may compare: the searchable text (decoded
//! header lines, stored headers, decoded parts and the stored body) and the
//! address form of each address field. Each reading is one line group of the
//! same text, so a needle the scan finds in one reading has all its trigrams
//! here.

use crate::imap::session::{search_content::searchable, search_header};

/// The indexed text of the message `raw`, folded later by the index.
#[must_use]
pub(crate) fn indexed_text(raw: &[u8]) -> String {
	let mut text = searchable(raw);
	for reading in search_header::address_readings(raw) {
		text.push('\n');
		text.push_str(&reading);
	}
	text
}
