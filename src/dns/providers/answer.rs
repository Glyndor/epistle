//! The error for a provider answer that does not parse.
//!
//! A provider answers with the request's own values now and then, a token
//! among them, and a parser quotes the value it refused in its message. The
//! message names the provider and the place the parse failed at, and nothing
//! else.

use crate::dns::provider::ProviderError;

/// The error for an answer of `service` that does not parse, at `place` (line
/// and column, counted from 1) when the parser gave one.
pub(crate) fn unparsable(service: &str, place: Option<(usize, usize)>) -> ProviderError {
	ProviderError::Remote(match place {
		Some((line, column)) => {
			format!("{service} answer cannot be parsed at line {line}, column {column}")
		}
		None => format!("{service} answer cannot be parsed"),
	})
}

/// The JSON body `text` of `service` as a `T`, or the error [`unparsable`]
/// names.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(
	service: &str,
	text: &str,
) -> Result<T, ProviderError> {
	serde_json::from_str(text)
		.map_err(|error| unparsable(service, crate::storage::unparsable::json_place(&error)))
}

/// A response with `body` as its text, for the tests that feed a provider's
/// decoder an answer without a server.
#[cfg(test)]
pub(crate) fn response(body: &str) -> reqwest::Response {
	reqwest::Response::from(axum::http::Response::new(body.to_string()))
}
