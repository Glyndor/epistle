//! What a free-busy request keeps from one object to the next.

use super::base::*;
use super::zones::component;
use super::{Limits, Scan, collect_busy};
use crate::webdav::tz::retained;

/// The bytes of padding in each zone definition.
const PAD: usize = 10_000;

/// An object with a zone of its own, unlike that of any other `n`.
fn object(n: usize) -> String {
	let pad = "x".repeat(PAD);
	let zone = format!(
		"BEGIN:VTIMEZONE\r\nTZID:Test/{n}\r\nX-PAD:{pad}\r\nBEGIN:STANDARD\r\n\
		DTSTART:19700101T000000\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0500\r\n\
		END:STANDARD\r\nEND:VTIMEZONE\r\n"
	);
	let start = format!("DTSTART;TZID=Test/{n}:20270301T080000");
	let event = component("e", &[&start, "DURATION:PT1H"]);
	format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{zone}{event}END:VCALENDAR\r\n")
}

#[test]
fn the_zones_of_many_objects_are_not_all_kept() {
	let limits = Limits {
		items: 10_000,
		..small()
	};
	let (from, to) = (dt("20270227T000000Z"), dt("20270310T000000Z"));
	let mut scan = Scan::default();
	for n in 0..20 {
		collect_busy(&object(n), from, to, &mut scan, limits).expect("read");
	}
	let most = retained::most();
	assert!((PAD..2 * PAD).contains(&most), "{most}");
}
