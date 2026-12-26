//! A member of 8 GiB or more: its size is carried by a PAX `size` record,
//! because the ustar size field holds 11 octal digits and a longer size is cut.

use super::*;

#[test]
fn a_member_of_eight_gib_keeps_its_size_in_a_pax_record() {
	let blocks = member_blocks("data/big", 0o600, 1u64 << 33);
	let mut reader = Reader::new(&blocks[..], u64::MAX);
	let member = reader.next_member().expect("read").expect("a member");
	assert_eq!(member.name, "data/big");
	assert_eq!(member.size, 1u64 << 33, "the size survives the header");
}

/// A name past 100 bytes and a size of 8 GiB: one PAX header holds both
/// records, and the reader gets the full name and the size from it.
#[test]
fn a_long_name_and_an_eight_gib_size_come_from_one_pax_header() {
	let name = format!("data/{}", "n".repeat(150 - "data/".len()));
	let blocks = member_blocks(&name, 0o600, 1u64 << 33);
	let mut reader = Reader::new(&blocks[..], u64::MAX);
	let member = reader.next_member().expect("read").expect("a member");
	assert_eq!(member.name, name);
	assert_eq!(member.size, 1u64 << 33, "the size survives the header");
}
