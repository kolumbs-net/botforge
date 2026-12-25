//! A bot's brain: the loop in which a model answers a message and calls the
//! bot's Lua tools on the way. It works with any provider (see `provider`) and
//! the owner's own key; neither the model nor any Lua tool ever sees that key.
//! The loop is synchronous and runs on Tokio's blocking pool, as the store and
//! the sandbox do.

use serde::Serialize;
use serde_json::Value;

use crate::provider::Provider;
use crate::store::{Said, Tool};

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

/// Answer as the bot the last message of `said`, the conversation so far.
/// `send` makes one model call, given the request
/// body; `run_tool` runs one of the bot's tools. The loop has no limit of its
/// own on calls, time or cost: the owner sets a spending limit on the API key.
pub fn answer(
    provider: Provider,
    model: &str,
    instructions: &str,
    tools: &[Tool],
    said: &[Said],
    send: impl Fn(&Value) -> Result<Value, String>,
    run_tool: impl Fn(&str, &Value) -> Result<Value, String>,
) -> Result<Answer, String> {
    let mut history = provider.opening(instructions, said);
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
    use serde_json::json;
    use std::cell::RefCell;

    fn said(by_bot: bool, text: &str) -> Said {
        Said { by_bot, text: text.into() }
    }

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

    /// Ask a model that gives `replies` in turn; also returns the requests it got.
    fn ask(
        provider: Provider,
        replies: &[Value],
        run_tool: impl Fn(&str, &Value) -> Result<Value, String>,
    ) -> (Answer, Vec<Value>) {
        let requests = RefCell::new(Vec::new());
        let send = |body: &Value| {
            let mut seen = requests.borrow_mut();
            seen.push(body.clone());
            Ok(replies[seen.len() - 1].clone())
        };
        let answer = answer(provider, "test-model", "Does sums.", &[add_tool()], &[said(false, "2 + 2?")], send, run_tool).unwrap();
        (answer, requests.into_inner())
    }

    /// The model calls `add` with 2 and 2 and then answers: what every provider
    /// must give, whatever its format. Returns the two requests.
    fn adds_and_answers(provider: Provider, replies: &[Value]) -> Vec<Value> {
        let (out, requests) = ask(provider, replies, |name, args| {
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
        requests
    }

    fn anthropic_replies() -> [Value; 2] {
        [
            json!({
                "stop_reason": "tool_use",
                "content": [
                    { "type": "thinking", "thinking": "I should add.", "signature": "c2ln" },
                    { "type": "text", "text": "Let me add." },
                    { "type": "tool_use", "id": "toolu_1", "name": "add", "input": { "a": 2, "b": 2 } }
                ],
                "usage": { "input_tokens": 100, "output_tokens": 20 }
            }),
            json!({
                "stop_reason": "end_turn",
                "content": [{ "type": "text", "text": "It is 4." }],
                "usage": { "input_tokens": 130, "output_tokens": 5 }
            }),
        ]
    }

    #[test]
    fn anthropic_calls_a_tool_and_then_answers() {
        let replies = anthropic_replies();
        let requests = adds_and_answers(Provider::Anthropic, &replies);
        assert_eq!(requests[0]["system"], json!("Does sums."));
        assert_eq!(requests[0]["tools"][0]["name"], json!("add"));
        assert_eq!(
            requests[1]["messages"],
            json!([
                { "role": "user", "content": "2 + 2?" },
                { "role": "assistant", "content": replies[0]["content"] },
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_1", "content": "4", "is_error": false }
                ] }
            ])
        );
    }

    #[test]
    fn openai_calls_a_tool_and_then_answers() {
        let replies = [
            json!({
                "status": "completed",
                "output": [
                    { "type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "b3BhcXVl" },
                    { "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "add",
                      "arguments": "{\"a\":2,\"b\":2}", "status": "completed" }
                ],
                "usage": { "input_tokens": 100, "output_tokens": 20 }
            }),
            json!({
                "status": "completed",
                "output": [{ "type": "message", "role": "assistant",
                    "content": [{ "type": "output_text", "text": "It is 4." }] }],
                "usage": { "input_tokens": 130, "output_tokens": 5 }
            }),
        ];
        let requests = adds_and_answers(Provider::OpenAi, &replies);
        assert_eq!(requests[0]["instructions"], json!("Does sums."));
        assert_eq!(requests[0]["tools"][0]["name"], json!("add"));
        assert_eq!(
            requests[1]["input"],
            json!([
                { "role": "user", "content": "2 + 2?" },
                replies[0]["output"][0],
                replies[0]["output"][1],
                { "type": "function_call_output", "call_id": "call_1", "output": "4" }
            ])
        );
    }

    #[test]
    fn gemini_calls_a_tool_and_then_answers() {
        let replies = [
            json!({
                "choices": [{ "finish_reason": "tool_calls", "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_1", "type": "function",
                        "function": { "name": "add", "arguments": "{\"a\":2,\"b\":2}" },
                        "extra_content": { "google": { "thought_signature": "c2ln" } }
                    }]
                } }],
                "usage": { "prompt_tokens": 100, "completion_tokens": 20 }
            }),
            json!({
                "choices": [{ "finish_reason": "stop", "message": { "role": "assistant", "content": "It is 4." } }],
                "usage": { "prompt_tokens": 130, "completion_tokens": 5 }
            }),
        ];
        let requests = adds_and_answers(Provider::Gemini, &replies);
        assert_eq!(requests[0]["tools"][0]["function"]["name"], json!("add"));
        assert_eq!(
            requests[1]["messages"],
            json!([
                { "role": "system", "content": "Does sums." },
                { "role": "user", "content": "2 + 2?" },
                replies[0]["choices"][0]["message"],
                { "role": "tool", "tool_call_id": "call_1", "content": "4" }
            ])
        );
    }

    #[test]
    fn earlier_messages_come_before_the_new_one() {
        let so_far = [said(false, "I am Anna."), said(true, "Hello Anna."), said(false, "Who am I?")];
        let talk = json!([
            { "role": "user", "content": "I am Anna." },
            { "role": "assistant", "content": "Hello Anna." },
            { "role": "user", "content": "Who am I?" }
        ]);
        let opening = |p: Provider| p.opening("Be kind.", &so_far);
        assert_eq!(json!(opening(Provider::Anthropic)), talk);
        assert_eq!(json!(opening(Provider::OpenAi)), talk);
        let chat = opening(Provider::Mistral);
        assert_eq!(chat[0], json!({ "role": "system", "content": "Be kind." }));
        assert_eq!(json!(chat[1..]), talk);
    }

    #[test]
    fn a_failed_tool_goes_back_as_an_error_and_the_loop_goes_on() {
        let (out, requests) = ask(Provider::Anthropic, &anthropic_replies(), |_, _| Err("kaput".into()));
        assert_eq!(out.answer, "It is 4.");
        assert!(!out.tool_calls[0].ok);
        let result = &requests[1]["messages"][2]["content"][0];
        assert_eq!(result["is_error"], json!(true));
        assert_eq!(result["content"], json!("kaput"));
    }
}
