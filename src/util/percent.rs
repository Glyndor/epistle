//! Percent encoding of bytes (RFC 3986 section 2.1).

/// Write each byte of `input` that `keep` does not accept as `%XX`. `keep`
/// is asked about ASCII only: any other byte is always written escaped.
pub(crate) fn encode(input: &[u8], keep: impl Fn(u8) -> bool) -> String {
	const HEX: &[u8; 16] = b"0123456789ABCDEF";
	let mut output = String::with_capacity(input.len());
	for &byte in input {
		if byte.is_ascii() && keep(byte) {
			output.push(char::from(byte));
		} else {
			output.push('%');
			output.push(char::from(HEX[usize::from(byte >> 4)]));
			output.push(char::from(HEX[usize::from(byte & 0x0f)]));
		}
	}
	output
}

/// The bytes `input` stands for. A `%` that two hexadecimal digits do not
/// follow is an ordinary character and stays as it is.
pub(crate) fn decode(input: &str) -> Vec<u8> {
	let bytes = input.as_bytes();
	let mut output = Vec::with_capacity(bytes.len());
	let mut rest = bytes;
	while let Some((&byte, after)) = rest.split_first() {
		if byte == b'%'
			&& let [high, low, tail @ ..] = after
			&& let (Some(high), Some(low)) = (digit(*high), digit(*low))
		{
			output.push(high << 4 | low);
			rest = tail;
		} else {
			output.push(byte);
			rest = after;
		}
	}
	output
}

fn digit(byte: u8) -> Option<u8> {
	char::from(byte)
		.to_digit(16)
		.and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
	use super::{decode, encode};

	#[test]
	fn decode_reads_an_escape() {
		assert_eq!(decode("a%20b"), b"a b".to_vec());
		assert_eq!(decode("%C3%A9"), "é".as_bytes().to_vec());
		assert_eq!(decode("%c3%a9"), "é".as_bytes().to_vec());
		assert_eq!(decode("%00"), b"\x00".to_vec());
		assert_eq!(decode("%FF"), b"\xff".to_vec());
	}

	#[test]
	fn decode_keeps_what_is_not_an_escape() {
		assert_eq!(decode("+"), b"+".to_vec());
		assert_eq!(decode("%"), b"%".to_vec());
		assert_eq!(decode("%4"), b"%4".to_vec());
		assert_eq!(decode("%zz"), b"%zz".to_vec());
		assert_eq!(decode("100%"), b"100%".to_vec());
		assert_eq!(decode("%%41"), b"%A".to_vec());
		assert_eq!(decode("%2541"), b"%41".to_vec());
		assert_eq!(decode("é"), "é".as_bytes().to_vec());
	}

	#[test]
	fn encode_escapes_what_keep_refuses() {
		let keep = |byte: u8| byte.is_ascii_alphanumeric();
		assert_eq!(encode(b"a b/\xc3\xa9", keep), "a%20b%2F%C3%A9");
	}

	#[test]
	fn encode_escapes_a_non_ascii_byte_even_when_keep_agrees() {
		assert_eq!(encode(b"a b/\xc3\xa9", |_| true), "a b/%C3%A9");
	}

	#[test]
	fn encode_of_nothing_is_nothing() {
		assert_eq!(encode(b"", |_| true), "");
	}
}
