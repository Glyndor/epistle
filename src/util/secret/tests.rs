use std::borrow::Cow;
use std::mem::ManuallyDrop;

use super::{Judged, Secret};

fn marker() -> String {
	format!("marker{}", uuid::Uuid::new_v4().simple())
}

#[test]
fn a_secret_reads_as_its_value_and_is_never_printed() {
	let marker = marker();
	let secret = Secret::new(marker.clone());
	assert_eq!(secret.as_str(), marker);
	assert!(!format!("{secret:?}").contains(&marker));

	let bytes = Secret::new(marker.clone().into_bytes());
	assert_eq!(&bytes[..], marker.as_bytes());
	assert_eq!(format!("{bytes:?}"), "<redacted>");
}

#[test]
fn a_judged_form_is_never_printed_and_outlives_its_candidate_as_a_secret() {
	let marker = marker();
	for judged in [
		Judged::new(Cow::Borrowed(marker.as_str())),
		Judged::new(Cow::Owned(marker.clone())),
	] {
		assert_eq!(format!("{judged:?}"), "<redacted>");
		assert!(judged == marker.as_str());
		assert_eq!(judged.into_secret().as_str(), marker);
	}
}

#[test]
fn a_judged_form_differs_from_another_word_and_from_its_prefix() {
	let judged = Judged::new(Cow::Borrowed("lantern"));
	assert!(judged != "harbour");
	assert!(judged != "lant");
}

#[test]
fn judged_forms_compare_by_content_whether_borrowed_or_owned() {
	let borrowed = Judged::new(Cow::Borrowed("lantern"));
	assert_eq!(borrowed, Judged::new(Cow::Owned("lantern".to_string())));
	assert_ne!(borrowed, Judged::new(Cow::Owned("harbour".to_string())));
}

#[test]
fn an_owned_judged_form_becomes_a_secret_in_the_same_buffer() {
	let form = marker();
	let buffer = form.as_ptr();
	let secret = Judged::new(Cow::Owned(form)).into_secret();
	assert_eq!(secret.as_ptr(), buffer);
}

#[test]
fn a_borrowed_judged_form_becomes_a_secret_with_the_same_bytes() {
	let form = "contraseña-ünïcode-密码";
	let secret = Judged::new(Cow::Borrowed(form)).into_secret();
	assert_eq!(secret.as_bytes(), form.as_bytes());
}

#[test]
fn a_secret_takes_a_vector_without_copying_it() {
	let value = marker().into_bytes();
	let buffer = value.as_ptr();
	let secret = Secret::new(value);
	assert_eq!(secret.as_ptr(), buffer);
}

#[test]
fn a_secret_is_written_through_to_its_value() {
	let mut secret = Secret::new("lantern".to_string());
	secret.push_str("-light");
	assert_eq!(secret.as_str(), "lantern-light");
}

#[test]
fn a_dropped_secret_leaves_its_bytes_cleared() {
	let mut secret = ManuallyDrop::new(Secret::new([0xa5_u8; 32]));
	// SAFETY: the array is held inline, so its memory outlives the drop, and
	// the secret is dropped this once. Only the plain bytes are read after it.
	unsafe { ManuallyDrop::drop(&mut secret) };
	assert_eq!(**secret, [0_u8; 32]);
}
