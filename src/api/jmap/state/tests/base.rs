use super::*;

#[test]
fn a_state_round_trips_and_is_bound_to_its_type() {
	let state = State {
		kind: Kind::Email,
		epoch: uuid::Uuid::now_v7(),
		position: 42,
	};
	let wire = state.encode();
	assert_eq!(State::decode(&wire, Kind::Email), Some(state));
	assert_eq!(State::decode(&wire, Kind::Mailbox), None);
	assert_eq!(State::decode("0", Kind::Email), None);
	assert_eq!(State::decode(&wire[..wire.len() - 2], Kind::Email), None);
}

#[test]
fn a_state_minted_with_a_numeric_epoch_is_still_read() {
	let number = 0x0123_4567_89ab_cdef_u64;
	let mut payload = vec![Kind::Email as u8];
	payload.extend_from_slice(&number.to_be_bytes());
	payload.extend_from_slice(&42u64.to_be_bytes());
	let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
	assert_eq!(
		State::decode(&wire, Kind::Email),
		Some(State {
			kind: Kind::Email,
			epoch: changelog::legacy_epoch(number),
			position: 42,
		})
	);
	assert_eq!(State::decode(&wire, Kind::Thread), None);
}

#[test]
fn a_state_of_any_other_length_is_refused() {
	for length in [0usize, 1, 17, 24, 26, 40] {
		let mut payload = vec![0u8; length];
		if let Some(kind) = payload.first_mut() {
			*kind = Kind::Email as u8;
		}
		let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
		let accepted = State::decode(&wire, Kind::Email).is_some();
		assert_eq!(accepted, length == 17 || length == 25, "{length} bytes");
	}
}

#[test]
fn the_kind_bytes_retired_by_renumbering_are_refused() {
	// Email was 1 and Thread was 3 before they were renumbered.
	for (retired, kind) in [(1u8, Kind::Email), (3u8, Kind::Thread)] {
		for payload_len in [17usize, 33] {
			let mut payload = vec![0u8; payload_len];
			payload[0] = retired;
			let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
			assert_eq!(
				State::decode(&wire, kind),
				None,
				"byte {retired}, {payload_len} bytes"
			);
		}
	}
}

#[test]
fn the_epoch_of_a_new_state_is_a_v7_uuid() {
	let dir = tempfile::tempdir().expect("tempdir");
	// The account's directory has to exist for its journal to be started.
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let wire = current_state(dir.path(), "alice", Kind::Mailbox).expect("state");
	let state = State::decode(&wire, Kind::Mailbox).expect("decode");
	assert_eq!(state.epoch.get_version_num(), 7);
	assert_eq!(wire.len(), 34, "25 bytes in base64url");
}
