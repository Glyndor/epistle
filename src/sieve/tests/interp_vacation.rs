//! `vacation :mime` with variables: text from the message or from `set` can
//! fill the entity's header values and body, but never add, change or end a
//! header of the reply. The reason is parsed as the script wrote it, first.

use super::super::interp::{Message, Outcome, VacationRequest, evaluate};
use super::super::parser::parse;
use super::super::vacation::entity::Entity;
use super::lexer::tokenize;

fn run(script: &str, raw: &[u8]) -> Outcome {
	let tokens = tokenize(script).expect("lex");
	let commands = parse(&tokens).expect("parse");
	let message = Message::parse(raw);
	evaluate(&commands, &message)
}

fn reply(script: &str, raw: &[u8]) -> VacationRequest {
	run(script, raw).vacation.expect("a reply")
}

fn entity_of(request: &VacationRequest) -> &Entity {
	request.entity.as_ref().expect("an entity")
}

#[test]
fn a_subject_cannot_add_a_content_type_to_the_reply() {
	let script = "require [\"vacation\", \"variables\"];\n\
		if header :matches \"subject\" \"*\" {\n\
		vacation :mime \"Content-Language: ${1}\n\nwritten body\";\n\
		}\n";
	let subjects: [&[u8]; 2] = [
		b"Subject: =?utf-8?q?en=0D=0AContent-Type:_text/html=0D=0A=0D=0A<b>evil</b>?=\r\n\r\nbody\r\n",
		b"Subject: en\nContent-Type: text/html\n\nbody\n",
	];
	for raw in subjects {
		let request = reply(script, raw);
		let entity = entity_of(&request);
		assert_eq!(entity.headers.len(), 1, "{:?}", entity.headers);
		assert!(entity.headers[0].starts_with("Content-Language: "));
		assert!(!entity.headers[0].contains(['\r', '\n']));
		assert_eq!(entity.body, "written body");
		assert_eq!(request.reason, "written body");
	}
}

#[test]
fn a_set_variable_with_line_breaks_cannot_add_a_header() {
	let script = "require [\"vacation\", \"variables\"];\n\
		set \"name\" \"Eve\nContent-Type: text/html\n\n<b>evil</b>\";\n\
		vacation :mime \"Content-Language: ${name}\n\nbody\";\n";
	let request = reply(script, b"Subject: hi\r\n\r\nbody\r\n");
	let entity = entity_of(&request);
	assert_eq!(entity.headers.len(), 1, "{:?}", entity.headers);
	assert!(entity.headers[0].starts_with("Content-Language: Eve"));
	assert!(!entity.headers[0].contains(['\r', '\n']));
	assert_eq!(entity.body, "body");
}

#[test]
fn a_whole_reason_that_is_a_variable_is_plain_text() {
	let script = "require [\"vacation\", \"variables\"];\n\
		set \"r\" \"Content-Type: text/html\n\n<b>hi</b>\";\n\
		vacation :mime \"${r}\";\n";
	let request = reply(script, b"Subject: hi\r\n\r\nbody\r\n");
	assert!(request.entity.is_none());
	assert_eq!(request.reason, "Content-Type: text/html\n\n<b>hi</b>");
}

#[test]
fn a_variable_in_the_body_stays_in_the_body() {
	let script = "require [\"vacation\", \"variables\"];\n\
		set \"b\" \"x\nContent-Type: text/html\n\n<b>evil</b>\";\n\
		vacation :mime \"Content-Language: en\n\n${b}\";\n";
	let request = reply(script, b"Subject: hi\r\n\r\nbody\r\n");
	let entity = entity_of(&request);
	assert_eq!(entity.headers, vec!["Content-Language: en".to_string()]);
	assert_eq!(entity.body, "x\nContent-Type: text/html\n\n<b>evil</b>");
}

#[test]
fn a_variable_in_a_header_with_an_ordinary_value_works() {
	let script = "require [\"vacation\", \"variables\"];\n\
		set \"lang\" \"es\";\n\
		vacation :mime \"Content-Language: ${lang}\n\nHola\";\n";
	let request = reply(script, b"Subject: hi\r\n\r\nbody\r\n");
	let entity = entity_of(&request);
	assert_eq!(entity.headers, vec!["Content-Language: es".to_string()]);
	assert_eq!(entity.body, "Hola");
}

#[test]
fn two_variables_in_one_header_line_are_both_expanded() {
	let script = "require [\"vacation\", \"variables\"];\n\
		set \"a\" \"fr\";\n\
		set \"b\" \"CA\";\n\
		vacation :mime \"Content-Language: ${a}-${b}\n\nBonjour\";\n";
	let request = reply(script, b"Subject: hi\r\n\r\nbody\r\n");
	let entity = entity_of(&request);
	assert_eq!(entity.headers, vec!["Content-Language: fr-CA".to_string()]);
	assert_eq!(entity.body, "Bonjour");
}

#[test]
fn an_expanded_header_line_over_998_octets_is_plain_text() {
	let long = "a".repeat(1000);
	let script = format!(
		"require [\"vacation\", \"variables\"];\n\
		set \"long\" \"{long}\";\n\
		vacation :mime \"Content-Language: ${{long}}\n\nbody\";\n"
	);
	let request = reply(&script, b"Subject: hi\r\n\r\nbody\r\n");
	assert!(request.entity.is_none());
	assert!(request.reason.starts_with("Content-Language: aaa"));
	assert!(request.reason.ends_with("\n\nbody"));
}
