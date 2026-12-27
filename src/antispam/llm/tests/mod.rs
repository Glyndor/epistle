pub use super::*;

pub(super) mod base;
pub(super) mod unit;

/// A chat-completions reply whose first choice carries `content`.
pub(super) fn completion(content: &str) -> String {
	serde_json::json!({
		"id": "chatcmpl-test",
		"object": "chat.completion",
		"choices": [{
			"index": 0,
			"message": { "role": "assistant", "content": content },
			"finish_reason": "stop"
		}]
	})
	.to_string()
}
