//! A bot's brain: the loop in which a model answers a message and calls the
//! bot's Lua tools on the way. It works with any provider (see `provider`) and
//! the owner's own key; neither the model nor any Lua tool ever sees that key.
//! The loop is synchronous and runs on Tokio's blocking pool, as the store and
//! the sandbox do.

use serde::Serialize;
use serde_json::Value;

use crate::provider::Provider;
use crate::store::Tool;

#[derive(Debug, Serialize)]
pub struct Answer {
    pub answer: String,
    pub provider: Provider,
    pub model: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
}

#[derive(Debug, Serialize)]
pub struct ToolCall {
    pub tool: String,
    pub arguments: Value,
    pub ok: bool,
    pub result: Value,
}

#[derive(Debug, Default, Serialize)]
pub struct Usage {
    pub model_calls: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Answer `message` as the bot. `send` makes one model call, given the request
/// body; `run_tool` runs one of the bot's tools. The loop has no limit of its
/// own on calls, time or cost: the owner sets a spending limit on the API key.
pub fn answer(
    provider: Provider,
    model: &str,
    instructions: &str,
    tools: &[Tool],
    message: &str,
    send: impl Fn(&Value) -> Result<Value, String>,
    run_tool: impl Fn(&str, &Value) -> Result<Value, String>,
) -> Result<Answer, String> {
    let mut history = provider.opening(instructions, message);
    let mut tool_calls = Vec::new();
    let mut usage = Usage::default();
    loop {
        let turn = provider.parse(&send(&provider.request(model, instructions, tools, &history))?)?;
        usage.model_calls += 1;
        usage.input_tokens += turn.input_tokens;
        usage.output_tokens += turn.output_tokens;
        if turn.calls.is_empty() {
            return Ok(Answer { answer: turn.text, provider, model: model.into(), tool_calls, usage });
        }
        // The reply goes back exactly as it came, then every result.
        history.extend(turn.replay);
        let mut results = Vec::new();
        for call in turn.calls {
            let arguments = call.arguments.clone().unwrap_or(Value::Null);
            let outcome = call.arguments.and_then(|a| run_tool(&call.name, &a));
            results.push((call.id, outcome.as_ref().map(as_text).map_err(String::clone)));
            tool_calls.push(ToolCall {
                tool: call.name,
                arguments,
                ok: outcome.is_ok(),
                result: outcome.unwrap_or_else(Value::String),
            });
        }
        history.extend(provider.results(&results));
    }
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn add_tool() -> Tool {
        Tool {
            bot: "calculator".into(),
            name: "add".into(),
            description: "a + b".into(),
            params: json!({ "type": "object" }),
            source: None,
            updated_by: String::new(),
            updated_at: String::new(),
        }
    }

    fn tool_use() -> Value {
        json!({
            "stop_reason": "tool_use",
            "content": [
                { "type": "thinking", "thinking": "I should add.", "signature": "c2ln" },
                { "type": "text", "text": "Let me add." },
                { "type": "tool_use", "id": "toolu_1", "name": "add", "input": { "a": 2, "b": 2 } }
            ],
            "usage": { "input_tokens": 100, "output_tokens": 20 }
        })
    }

    fn end_turn(text: &str) -> Value {
        json!({
            "stop_reason": "end_turn",
            "content": [{ "type": "text", "text": text }],
            "usage": { "input_tokens": 130, "output_tokens": 5 }
        })
    }

    /// Ask a model that gives `replies` in turn; also returns the requests it got.
    fn ask(replies: &[Value], run_tool: impl Fn(&str, &Value) -> Result<Value, String>) -> (Answer, Vec<Value>) {
        let requests = RefCell::new(Vec::new());
        let send = |body: &Value| {
            let mut seen = requests.borrow_mut();
            seen.push(body.clone());
            Ok(replies[seen.len() - 1].clone())
        };
        let answer = answer("test-model", "Does sums.", &[add_tool()], "2 + 2?", send, run_tool).unwrap();
        (answer, requests.into_inner())
    }

    #[test]
    fn the_model_calls_a_tool_and_then_answers() {
        let (out, requests) = ask(&[tool_use(), end_turn("It is 4.")], |name, args| {
            assert_eq!((name, args), ("add", &json!({ "a": 2, "b": 2 })));
            Ok(json!(4))
        });
        assert_eq!(out.answer, "It is 4.");
        assert_eq!(
            serde_json::to_value(&out.tool_calls).unwrap(),
            json!([{ "tool": "add", "arguments": { "a": 2, "b": 2 }, "ok": true, "result": 4 }])
        );
        assert_eq!((out.usage.model_calls, out.usage.input_tokens, out.usage.output_tokens), (2, 230, 25));

        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["system"], json!("Does sums."));
        assert_eq!(requests[0]["tools"][0]["name"], json!("add"));
        assert_eq!(
            requests[1]["messages"],
            json!([
                { "role": "user", "content": "2 + 2?" },
                { "role": "assistant", "content": tool_use()["content"] },
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_1", "content": "4", "is_error": false }
                ] }
            ])
        );
    }

    #[test]
    fn a_failed_tool_goes_back_as_an_error_and_the_loop_goes_on() {
        let (out, requests) = ask(&[tool_use(), end_turn("I could not add.")], |_, _| Err("kaput".into()));
        assert_eq!(out.answer, "I could not add.");
        assert!(!out.tool_calls[0].ok);
        let result = &requests[1]["messages"][2]["content"][0];
        assert_eq!(result["is_error"], json!(true));
        assert_eq!(result["content"], json!("kaput"));
    }
}
