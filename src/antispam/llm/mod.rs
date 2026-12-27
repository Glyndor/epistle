//! LLM-assisted spam screening for the uncertain band.
//!
//! Sits next to [`super::hook`]: the local Bayesian classifier is cheap and
//! trusted at the extremes, but its score is uninformative in the middle —
//! exactly the messages that need a second opinion. When the score lands in
//! the configured band, [`LlmClassifier::consult`] forwards a minimal excerpt
//! of the message to a chat-completions endpoint and parses its reply into
//! the same [`HookVerdict`] the scanner hook uses.
//!
//! A transport error or a timeout is logged at WARN and reported as
//! [`ConsultOutcome::Failed`]: the message is left to what the server does
//! without the model, so an LLM outage never blocks mail. A reply of another
//! shape is a failure too, never an acceptance. With SubjectPass on, a message
//! of the uncertain band whose consultation failed is challenged, as it is
//! without the model.
//! An LLM cannot reject a message — its strongest action is `Quarantine`, so a
//! hallucination never silently drops legitimate mail.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::hook::HookVerdict;
use crate::config::{EndpointClass, classify_endpoint};

mod plain;

/// What [`LlmClassifier::consult`] returned, separating a clean verdict from
/// a failure that the caller may want to count (the classifier itself does
/// not own the metrics counters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsultOutcome {
	/// The model answered with a usable reply.
	Verdict(HookVerdict),
	/// The call failed (transport, timeout, parse, shape, non-success status):
	/// fail open, treat as `Accept`, and the caller should count it.
	Failed,
}

/// Cap on the LLM response body. The model is asked to emit a tiny JSON
/// object; a 64 KiB ceiling is defence in depth, applied chunk-by-chunk so a
/// missing or lying `content_length` cannot bypass it. Mirrors the cap in
/// `acme/transport/mod.rs`.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Confidence above which a `spam: true` reply escalates the message. Below
/// this, an LLM saying "spam" is treated as a weak signal and the message is
/// accepted — a hallucination never costs legitimate mail.
const QUARANTINE_CONFIDENCE: f64 = 0.8;

/// The fields the prompt asks the model to populate; any other field makes
/// the reply a failure.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LlmReply {
	spam: bool,
	confidence: f64,
}

/// The chat-completions envelope the endpoint answers with.
#[derive(Debug, Deserialize)]
struct Completion {
	choices: Vec<Choice>,
}

/// One choice of a chat-completions reply.
#[derive(Debug, Deserialize)]
struct Choice {
	message: ChoiceMessage,
}

/// The message of a choice; its `content` carries the verdict as JSON text.
#[derive(Debug, Deserialize)]
struct ChoiceMessage {
	content: String,
}

/// Read the verdict from a chat-completions reply: the content of the first
/// choice must be the strict JSON `{spam, confidence}`. A reply of any other
/// shape is a failure, which the caller counts; it is never an acceptance.
fn parse_reply(body: &[u8]) -> ConsultOutcome {
	let Ok(completion) = serde_json::from_slice::<Completion>(body) else {
		return ConsultOutcome::Failed;
	};
	let Some(choice) = completion.choices.first() else {
		return ConsultOutcome::Failed;
	};
	let Ok(reply) = serde_json::from_str::<LlmReply>(&choice.message.content) else {
		return ConsultOutcome::Failed;
	};
	ConsultOutcome::Verdict(if reply.spam && reply.confidence >= QUARANTINE_CONFIDENCE {
		HookVerdict::Quarantine
	} else {
		HookVerdict::Accept
	})
}

/// Build the prompt body. Kept small: only the headers we trust to share
/// (`From`, `Subject`, `Reply-To`) and the first `max_body_bytes` of the text
/// the message shows a reader. Authentication-result headers, `Authorization`,
/// `Received`, DKIM/ARC seals, attachments, their file names and the messages
/// a message encloses never reach the model.
fn build_request_body(max_body_bytes: usize, raw: &[u8]) -> Vec<u8> {
	let mut out = String::with_capacity(raw.len().min(max_body_bytes * 2));
	for header in extract_safe_headers(raw) {
		out.push_str(&header);
		out.push('\n');
	}
	out.push_str("\n--- BODY (truncated) ---\n");
	out.push_str(&body_text(raw, max_body_bytes));
	out.into_bytes()
}

/// The text parts of the top-level message as a reader sees them: decoded,
/// converted to UTF-8, HTML shown as text, one part after another, cut to at
/// most `max_body_bytes`. Attachments and the messages nested in the message
/// are not part of the text.
fn body_text(raw: &[u8], max_body_bytes: usize) -> String {
	let parsed = mail_parser::MessageParser::default()
		.max_depth(super::attachments::MAX_DEPTH)
		.max_parts(crate::util::mail_parser::MAX_PARTS)
		.parse(raw);
	let Some(message) = parsed else {
		return String::new();
	};
	let mut text = String::new();
	for part in message.text_bodies() {
		text.push_str(&part);
		text.push('\n');
	}
	cut_at_boundary(&mut text, max_body_bytes);
	text
}

/// Extract only the headers the operator asked us to send (`From`, `Subject`,
/// `Reply-To`). Headers are matched case-insensitively, and the first instance
/// of each is kept, each at most `MAX_HEADER_BYTES` and all together at most
/// `MAX_HEADERS_BYTES`. The implementation is line-based — RFC 5322 folded headers
/// are joined onto their predecessor for safety, so a folded `Subject` is not
/// silently truncated. Line endings are normalized so both LF and CRLF input
/// parse the same way; the real wire form is CRLF.
fn extract_safe_headers(raw: &[u8]) -> Vec<String> {
	let mut kept: Vec<String> = Vec::new();
	let mut current: Option<String> = None;
	let mut total = 0usize;
	for line in raw.split(|b| *b == b'\n') {
		// The header section has its own ceiling, so a message cannot send a
		// provider more than the operator sized for it through the headers.
		if total >= MAX_HEADERS_BYTES {
			break;
		}
		let line = line.strip_suffix(b"\r").unwrap_or(line);
		// Header continuation: starts with whitespace. RFC 5322 collapses the
		// leading whitespace to a single space when unfolding, so we trim it
		// before joining onto the previous line.
		if line.first().is_some_and(|b| b.is_ascii_whitespace()) {
			if let Some(existing) = current.as_mut() {
				let trimmed = String::from_utf8_lossy(line).trim().to_string();
				if !trimmed.is_empty() && existing.len() < MAX_HEADER_BYTES {
					existing.push(' ');
					existing.push_str(&trimmed);
					cut_at_boundary(existing, MAX_HEADER_BYTES);
				}
			}
			continue;
		}
		// Empty line ends the header block.
		if line.is_empty() {
			if let Some(prev) = current.take() {
				kept.push(prev);
			}
			break;
		}
		if let Some(prev) = current.take() {
			total += prev.len();
			kept.push(prev);
		}
		// Header line `Name: Value`.
		if let Some((name, value)) = split_header(line)
			&& (matches_header_name(&name, "from")
				|| matches_header_name(&name, "subject")
				|| matches_header_name(&name, "reply-to"))
		{
			let mut header = format!("{name}: {value}");
			cut_at_boundary(&mut header, MAX_HEADER_BYTES);
			current = Some(header);
		}
	}
	if let Some(prev) = current {
		kept.push(prev);
	}
	kept
}

/// The most one forwarded header may take, once unfolded.
const MAX_HEADER_BYTES: usize = 1024;

/// The most all the forwarded headers may take together. The documented limit
/// is for headers and body, so the body keeps its `max_body_bytes` on top of
/// this and the whole stays within a small, fixed multiple of what was sized.
const MAX_HEADERS_BYTES: usize = 4096;

/// Cut `text` to at most `max` bytes, on a character boundary.
fn cut_at_boundary(text: &mut String, max: usize) {
	if text.len() <= max {
		return;
	}
	let mut end = max;
	while !text.is_char_boundary(end) {
		end -= 1;
	}
	text.truncate(end);
}

fn split_header(line: &[u8]) -> Option<(String, String)> {
	let colon = line.iter().position(|b| *b == b':')?;
	let name = String::from_utf8_lossy(&line[..colon]).into_owned();
	let value = String::from_utf8_lossy(&line[colon + 1..])
		.trim()
		.to_string();
	Some((name, value))
}

fn matches_header_name(name: &str, want: &str) -> bool {
	name.eq_ignore_ascii_case(want)
}

/// Read a response body, refusing any payload past [`MAX_RESPONSE_BYTES`].
/// Enforced chunk-by-chunk — `content_length` may be absent or wrong.
async fn read_capped_body(response: reqwest::Response) -> Result<Vec<u8>, reqwest::Error> {
	let mut response = response;
	let mut buf = Vec::new();
	while let Some(chunk) = response.chunk().await? {
		let projected = buf.len().saturating_add(chunk.len());
		if projected > MAX_RESPONSE_BYTES {
			// Truncate the over-cap chunk to land exactly on the limit, so the
			// parser still sees a complete reply when the limit is hit on a
			// single oversized chunk. This is fail-open: a truncated body will
			// not parse as our strict JSON shape and is counted as a failure.
			let allowed = MAX_RESPONSE_BYTES - buf.len();
			buf.extend_from_slice(&chunk[..allowed]);
			break;
		}
		buf.extend_from_slice(&chunk);
	}
	Ok(buf)
}

/// The chat-completions request body the model receives. Mirrors the minimal
/// shape OpenAI-compatible APIs expect: `model`, `messages`, and a JSON-only
/// response instruction.
fn openai_request_json(model: &str, excerpt: &[u8]) -> Vec<u8> {
	let excerpt = String::from_utf8_lossy(excerpt);
	serde_json::json!({
		"model": model,
		"messages": [
			{
				"role": "system",
				"content": "You are an email spam classifier. Respond with JSON only, of the form {\"spam\": bool, \"confidence\": number in [0,1]}."
			},
			{
				"role": "user",
				"content": excerpt.as_ref()
			}
		],
		"response_format": { "type": "json_object" },
		"temperature": 0,
	})
	.to_string()
	.into_bytes()
}

/// LLM-backed spam classifier paired with its uncertain band.
///
/// The band lives alongside the classifier so the delivery path can answer
/// "should I call?" with a single `is_uncertain(score)` check, and so a
/// configured band and a configured classifier cannot drift apart.
pub struct LlmHook {
	/// The HTTP classifier, shared across listeners.
	pub classifier: Arc<LlmClassifier>,
	/// Inclusive lower bound of the uncertain band.
	pub low: f64,
	/// Inclusive upper bound of the uncertain band.
	pub high: f64,
}

impl LlmHook {
	/// Build the hook from the `[antispam_llm]` section, or `None` when the
	/// section is absent. Lives here rather than in `serve` so the wiring is next
	/// to the type it wires and `src/cli/serve/mod.rs` stays under the line limit.
	pub fn from_config(cfg: Option<&crate::config::Llm>) -> std::io::Result<Option<Self>> {
		let Some(cfg) = cfg else {
			return Ok(None);
		};
		let api_key = cfg.read_api_key().map_err(std::io::Error::other)?;
		let classifier = LlmClassifier::new(
			&cfg.endpoint,
			&api_key,
			&cfg.model,
			cfg.timeout_secs,
			cfg.max_body_bytes,
			cfg.allow_private_endpoint,
		)
		.map_err(|e| std::io::Error::other(format!("llm hook: {e}")))?;
		Ok(Some(Self {
			classifier: std::sync::Arc::new(classifier),
			low: cfg.uncertain_low,
			high: cfg.uncertain_high,
		}))
	}
}

impl LlmHook {
	/// Whether `score` lands inside the configured band and therefore needs
	/// the LLM to decide.
	pub fn is_uncertain(&self, score: f64) -> bool {
		score >= self.low && score <= self.high
	}
}

/// The HTTP client for an endpoint. A plain `http` endpoint gets the address
/// check of [`plain::PlainResolver`], and no proxy and no kept connection,
/// since a proxy would see the key and a kept connection would skip the check.
fn build_client(
	class: Option<EndpointClass>,
	allow_private: bool,
	timeout_secs: u64,
) -> Result<reqwest::Client, reqwest::Error> {
	let mut builder = reqwest::Client::builder()
		.timeout(Duration::from_secs(timeout_secs))
		.redirect(reqwest::redirect::Policy::none());
	if class.is_some_and(EndpointClass::is_plain) {
		builder = builder
			.no_proxy()
			.pool_max_idle_per_host(0)
			.dns_resolver(Arc::new(plain::PlainResolver { allow_private }));
	}
	builder.build()
}

/// LLM-backed spam classifier. POSTs a minimal message excerpt to a chat-
/// completions endpoint and parses its reply into a [`HookVerdict`].
pub struct LlmClassifier {
	client: reqwest::Client,
	endpoint: String,
	api_key: String,
	model: String,
	max_body_bytes: usize,
	/// How the endpoint may be reached; `None` when it cannot be classified.
	class: Option<EndpointClass>,
	allow_private: bool,
}

impl LlmClassifier {
	/// Build a classifier that POSTs to `endpoint` with `api_key` as bearer
	/// token, using `model` for every request, with a per-request timeout of
	/// `timeout_secs` and a per-message body cap of `max_body_bytes`. A plain
	/// `http` endpoint is used only where [`classify_endpoint`] allows it, with
	/// `allow_private` deciding private addresses.
	pub fn new(
		endpoint: &str,
		api_key: &str,
		model: &str,
		timeout_secs: u64,
		max_body_bytes: usize,
		allow_private: bool,
	) -> Result<Self, reqwest::Error> {
		let class = classify_endpoint(endpoint, allow_private).ok();
		Ok(LlmClassifier {
			client: build_client(class, allow_private, timeout_secs)?,
			endpoint: endpoint.to_string(),
			api_key: api_key.to_string(),
			model: model.to_string(),
			max_body_bytes,
			class,
			allow_private,
		})
	}

	/// Test seam: redirect requests to a different base URL while keeping the
	/// path (`/chat/completions`). Production code constructs the classifier
	/// with the absolute endpoint URL it wants to hit.
	#[doc(hidden)]
	pub fn with_base(mut self, base: &str) -> Self {
		self.endpoint = format!("{base}/chat/completions");
		self.class = classify_endpoint(&self.endpoint, self.allow_private).ok();
		self
	}

	/// Ask the LLM whether `raw` (a full RFC 5322 message) is spam. Returns the
	/// outcome distinguishing a clean verdict from a failure (which the caller
	/// counts as `llm_failed`).
	pub async fn consult(&self, raw: &[u8]) -> ConsultOutcome {
		// The key and the text are not sent to a plain endpoint that is not
		// allowed: the answer is the one for a provider that does not respond.
		if !self.class.is_some_and(EndpointClass::may_send) {
			tracing::warn!(
				"llm endpoint is plain http to an address it may not use; not sent, accepting"
			);
			return ConsultOutcome::Failed;
		}
		// Parsing the whole message takes time in proportion to its size, so the
		// excerpt is built off the runtime and the request waits for it.
		let max_body_bytes = self.max_body_bytes;
		let raw = raw.to_vec();
		let excerpt =
			match tokio::task::spawn_blocking(move || build_request_body(max_body_bytes, &raw))
				.await
			{
				Ok(excerpt) => excerpt,
				Err(error) => {
					tracing::warn!(%error, "llm excerpt failed; accepting");
					return ConsultOutcome::Failed;
				}
			};
		let body = openai_request_json(&self.model, &excerpt);
		let response = match self
			.client
			.post(&self.endpoint)
			.bearer_auth(&self.api_key)
			.header(reqwest::header::CONTENT_TYPE, "application/json")
			.body(body)
			.send()
			.await
		{
			Ok(response) => response,
			Err(error) => {
				tracing::warn!(%error, "llm request failed; accepting");
				return ConsultOutcome::Failed;
			}
		};
		if !response.status().is_success() {
			let status = response.status();
			tracing::warn!(%status, "llm returned non-success; accepting");
			return ConsultOutcome::Failed;
		}
		match read_capped_body(response).await {
			Ok(bytes) => {
				let outcome = parse_reply(&bytes);
				if outcome == ConsultOutcome::Failed {
					tracing::warn!("llm reply has no usable verdict; accepting");
				}
				outcome
			}
			Err(error) => {
				tracing::warn!(%error, "llm body read failed; accepting");
				ConsultOutcome::Failed
			}
		}
	}
}

#[cfg(test)]
mod tests;
