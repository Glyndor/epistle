use super::*;

#[test]
fn parses_simple_commands() {
	assert_eq!(
		parse("a1 CAPABILITY", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.command,
		Command::Capability
	);
	assert_eq!(
		parse("a2 noop", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.command,
		Command::Noop
	);
	assert_eq!(
		parse("a3 LOGOUT", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.tag,
		"a3".to_string()
	);
}

#[test]
fn parses_list_and_select() {
	assert_eq!(
		parse(r#"a1 LIST "" "*""#, DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.command,
		Command::List(ListCommand {
			reference: String::new(),
			patterns: vec!["*".into()],
			..ListCommand::default()
		})
	);
	assert_eq!(
		parse("a2 SELECT INBOX", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.command,
		Command::Select {
			mailbox: "INBOX".into(),
			qresync: None,
		}
	);
}

#[test]
fn parses_fetch_variants() {
	let parsed = parse("a1 FETCH 1:5 (FLAGS RFC822.SIZE)", DEFAULT_APPEND_LIMIT).expect("parses");
	let Command::Fetch {
		sequence,
		items,
		uid,
		changed_since,
		..
	} = parsed.command
	else {
		panic!("expected fetch");
	};
	assert!(!uid);
	assert_eq!(changed_since, None);
	assert_eq!(items, vec![FetchItem::Flags, FetchItem::Rfc822Size]);
	assert!(sequence.contains(3, 10, &[]));
	assert!(!sequence.contains(6, 10, &[]));

	let parsed = parse("a2 UID FETCH 1:* (BODY[])", DEFAULT_APPEND_LIMIT).expect("parses");
	let Command::Fetch { items, uid, .. } = parsed.command else {
		panic!("expected fetch");
	};
	assert!(uid);
	assert!(items.contains(&FetchItem::Body));
	assert!(items.contains(&FetchItem::Uid));
}

#[test]
fn sequence_star_means_max() {
	let set = parse_sequence_set("*").expect("parses");
	assert!(set.contains(7, 7, &[]));
	assert!(!set.contains(6, 7, &[]));
	let set = parse_sequence_set("3:*").expect("parses");
	assert!(set.contains(3, 7, &[]));
	assert!(set.contains(7, 7, &[]));
	assert!(!set.contains(2, 7, &[]));
}

#[test]
fn rejects_malformed_lines() {
	assert_eq!(
		parse("CAPABILITY", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
	assert_eq!(parse("", DEFAULT_APPEND_LIMIT), Err(ParseError::Malformed));
	assert_eq!(
		parse("ta!g NOOP", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn a_plus_sign_in_the_tag_is_malformed() {
	// RFC 9051: a tag is any ASTRING-CHAR except "+", so an answer `+ OK` to a
	// command tagged `+` would read as a continuation request.
	for line in ["+ NOOP", "+a NOOP", "a+1 NOOP"] {
		assert_eq!(
			parse(line, DEFAULT_APPEND_LIMIT),
			Err(ParseError::Malformed),
			"{line}"
		);
	}
	for line in [
		"+ AUTHENTICATE PLAIN",
		"+a AUTHENTICATE PLAIN",
		"a+1 AUTHENTICATE PLAIN",
	] {
		assert_eq!(
			parse_line(line, DEFAULT_APPEND_LIMIT).err(),
			Some(ParseError::Malformed),
			"{line}"
		);
	}
}

#[test]
fn dots_dashes_and_underscores_in_the_tag_are_accepted() {
	assert_eq!(
		parse("a.1-b_2 NOOP", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.tag,
		"a.1-b_2".to_string()
	);
}

#[test]
fn a_tag_of_32_characters_is_accepted_and_one_of_33_is_malformed() {
	let at_cap = "a".repeat(32);
	assert_eq!(
		parse(&format!("{at_cap} NOOP"), DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.tag,
		at_cap
	);
	let over = "a".repeat(33);
	assert_eq!(
		parse(&format!("{over} NOOP"), DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn a_line_over_the_folded_command_line_cap_is_refused() {
	// The connection applies MAX_COMMAND_LINE to the physical line; the parser
	// applies the bound of a line with its literals folded in.
	let line = format!("a1 CREATE \"{}\"", "x".repeat(MAX_LITERAL_COMMAND_LINE));
	assert_eq!(
		parse(&line, DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn unknown_commands_keep_the_tag() {
	assert_eq!(
		parse("a1 XFROBNICATE", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Unknown("a1".to_string()))
	);
	assert_eq!(
		parse("a2 STARTTLS", DEFAULT_APPEND_LIMIT)
			.expect("parses")
			.command,
		Command::StartTls
	);
}

#[test]
fn rejects_bad_arguments() {
	assert_eq!(
		parse("a1 FETCH 0 (FLAGS)", DEFAULT_APPEND_LIMIT),
		Err(ParseError::BadArguments("a1".to_string()))
	);
	assert_eq!(
		parse("a1 FETCH 1 (BOGUS)", DEFAULT_APPEND_LIMIT),
		Err(ParseError::BadArguments("a1".to_string()))
	);
}
