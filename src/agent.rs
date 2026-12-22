//! A bot's brain: the loop in which the model answers a message and calls the
//! bot's Lua tools on the way. It talks to the Claude Messages API with the
//! owner's own key; neither the model nor any Lua tool ever sees that key.
//! The loop is synchronous and runs on Tokio's blocking pool, as the store and
//! the sandbox do.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};

use crate::store::Tool;

pub const DEFAULT_MODEL: &str = "claude-haiku-5-5";
/// The name under which the owner stores the key with `set_key`.
pub const KEY_NAME: &str = "anthropic";

const API_URL: &str = "https://api.anthropic.com/v1/messages";
const API_VERSION: &str = "2023-06-01";
const MAX_TOKENS: u32 = 8192;
/// Bounds on one question, so a confused bot cannot run up a bill.
const MAX_MODEL_CALLS: usize = 10;
const TIME_LIMIT: Duration = Duration::from_secs(120);
/// A longer tool result is cut before the model reads it (and is billed for it).
const MAX_TOOL_RESULT: usize = 50_000;

#[derive(Debug, Serialize)]
pub struct Answer {
    pub answer: String,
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
/// body and the time left; `run_tool` runs one of the bot's tools.
pub fn answer(
    model: &str,
    instructions: &str,
    tools: &[Tool],
    message: &str,
    send: impl Fn(&Value, Duration) -> Result<Value, String>,
    run_tool: impl Fn(&str, &Value) -> Result<Value, String>,
) -> Result<Answer, String> {
    let deadline = Instant::now() + TIME_LIMIT;
    let mut messages = vec![json!({ "role": "user", "content": message })];
    let mut calls = Vec::new();
    let mut usage = Usage::default();

    let mut request = json!({ "model": model, "max_tokens": MAX_TOKENS });
    if !instructions.trim().is_empty() {
        request["system"] = json!(instructions);
    }
    if !tools.is_empty() {
        request["tools"] = tools
            .iter()
            .map(|t| json!({ "name": t.name, "description": t.description, "input_schema": t.params }))
            .collect();
    }

    while usage.model_calls < MAX_MODEL_CALLS {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("no answer within {} seconds", TIME_LIMIT.as_secs()));
        }
        request["messages"] = json!(messages);
        let reply = send(&request, left)?;
        usage.model_calls += 1;
        usage.input_tokens += reply["usage"]["input_tokens"].as_u64().unwrap_or(0);
        usage.output_tokens += reply["usage"]["output_tokens"].as_u64().unwrap_or(0);

        let content = reply["content"].as_array().cloned().unwrap_or_default();
        match reply["stop_reason"].as_str().unwrap_or("") {
            "tool_use" => {
                let mut results = Vec::new();
                for block in content.iter().filter(|b| b["type"] == "tool_use") {
                    let name = block["name"].as_str().unwrap_or("");
                    let outcome = run_tool(name, &block["input"]);
                    let ok = outcome.is_ok();
                    let result = outcome.unwrap_or_else(Value::String);
                    results.push(json!({
                        "type": "tool_result",
                        "tool_use_id": block["id"],
                        "content": clip(as_text(&result)),
                        "is_error": !ok,
                    }));
                    calls.push(ToolCall { tool: name.into(), arguments: block["input"].clone(), ok, result });
                }
                if results.is_empty() {
                    return Err("the model asked for a tool without naming one".into());
                }
                // The reply goes back exactly as it came, then every result.
                messages.push(json!({ "role": "assistant", "content": content }));
                messages.push(json!({ "role": "user", "content": results }));
            }
            "refusal" => return Err("the model declined to answer this".into()),
            "max_tokens" => return Err(format!("the answer was longer than {MAX_TOKENS} tokens and was cut off")),
            "end_turn" | "stop_sequence" => {
                let answer = content.iter().filter_map(|b| b["text"].as_str()).collect::<String>();
                return Ok(Answer { answer, model: model.into(), tool_calls: calls, usage });
            }
            other => return Err(format!("the model stopped unexpectedly ({other})")),
        }
    }
    Err(format!("the bot was still calling tools after {MAX_MODEL_CALLS} model calls; stopped"))
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn clip(mut s: String) -> String {
    if s.len() > MAX_TOOL_RESULT {
        let cut = (0..=MAX_TOOL_RESULT).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0);
        s.truncate(cut);
        s.push_str("\n[result cut here: it was too long]");
    }
    s
}

/// One call to the Claude Messages API.
// ring, not aws-lc, as in the auth crate: it builds on the 32-bit ARM host.
#[allow(deprecated)]
pub fn call_claude(key: &str, body: &Value, timeout: Duration) -> Result<Value, String> {
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .into();
    let mut response = agent
        .post(API_URL)
        .header("x-api-key", key.trim())
        .header("anthropic-version", API_VERSION)
        .header("content-type", "application/json")
        .send(body.to_string())
        .map_err(|e| format!("cannot reach the Claude API: {e}"))?;
    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("cannot read the Claude API's answer: {e}"))?;
    let reply: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if status == 200 {
        return Ok(reply);
    }
    let reason = reply["error"]["message"].as_str().unwrap_or("no reason given");
    Err(match status {
        401 => "the Claude API refused the stored key; set a valid one with set_key".into(),
        404 => format!("the Claude API does not know this model or address: {reason}"),
        429 | 529 => format!("the Claude API is busy or your limit is reached, try again later: {reason}"),
        _ => format!("the Claude API answered {status}: {reason}"),
    })
}
