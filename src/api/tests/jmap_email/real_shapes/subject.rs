//! A Latin-1 subject split over three folded encoded-words, and a
//! `multipart/alternative` body in Latin-1 quoted-printable.

use super::*;

#[tokio::test]
async fn folded_latin1_subject_words_decode_into_one_phrase() {
	let (store, ids) = Store::open(&[LATIN1]);
	let email = store.get(&ids[0], json!({})).await;
	assert_eq!(
		email["subject"],
		"Confirmación de asignación del artículo recibió por José"
	);
}

#[tokio::test]
async fn latin1_quoted_printable_bodies_keep_their_accents() {
	let (store, ids) = Store::open(&[LATIN1]);
	let email = store
		.get(
			&ids[0],
			json!({"fetchTextBodyValues": true, "fetchHTMLBodyValues": true}),
		)
		.await;
	assert_eq!(
		email["preview"],
		"Hola José, Confirmamos que la asignación se recibió correctamente. \
		 El artículo sigue en revisión. Un saludo."
	);
	assert_eq!(email["textBody"][0]["partId"], "1");
	assert_eq!(email["textBody"][0]["type"], "text/plain");
	assert_eq!(email["textBody"][0]["charset"], "iso-8859-1");
	assert_eq!(email["htmlBody"][0]["partId"], "2");
	assert_eq!(email["htmlBody"][0]["type"], "text/html");
	let text = &email["bodyValues"]["1"];
	assert_eq!(text["isEncodingProblem"], false, "{text}");
	for word in ["José", "asignación", "recibió", "artículo", "revisión"] {
		assert!(
			text["value"].as_str().expect("text").contains(word),
			"{word}"
		);
	}
	let html = email["bodyValues"]["2"]["value"].as_str().expect("html");
	assert!(html.contains("asignación se recibió"), "{html}");
	assert!(html.contains("charset=iso-8859-1\">"), "{html}");
}

#[tokio::test]
async fn text_search_finds_accented_words_across_the_subject_and_the_body() {
	let (store, ids) = Store::open(&[LATIN1, REPLY]);
	// "asignación del" and "recibió por" cross the borders between the
	// encoded-words of the subject; the exact subject above proves no folding
	// space survives between them.
	for term in [
		"asignación",
		"recibió",
		"REVISIÓN",
		"José asignación",
		"\"asignación del\"",
		"\"recibió por\"",
		"\"artículo recibió\"",
	] {
		assert_eq!(store.text_search(term).await, json!([ids[0]]), "{term}");
	}
	assert_eq!(store.text_search("inexistente").await, json!([]));
}
