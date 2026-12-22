//! The model providers a bot can think with. Each speaks one of three wire
//! formats; an adapter turns a question, its tools and their results into that
//! format, and a reply into a [`Turn`], so the loop in `agent` knows no
//! provider. A new provider with a known format is one more line in `spec`.

use std::sync::Arc;
use std::time::Duration;

use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::Tool;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Anthropic,
    OpenAi,
    Gemini,
    Mistral,
    OpenRouter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    /// Anthropic's Messages API.
    Messages,
    /// OpenAI's Responses API: its reasoning models refuse tools in the older
    /// Chat Completions API.
    Responses,
    /// Chat Completions, the format other providers copied from OpenAI.
    Chat,
}

/// Anthropic's API requires a maximum length for each reply.
const MAX_TOKENS: u32 = 8192;
/// How long one API call may take before the connection counts as dead.
const CALL_TIMEOUT: Duration = Duration::from_secs(600);

/// One reply of the model, whatever the provider.
#[derive(Debug, Default)]
pub struct Turn {
    pub text: String,
    pub calls: Vec<Call>,
    /// The reply as it must go back with the next request, unchanged.
    pub replay: Vec<Value>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug)]
pub struct Call {
    pub id: String,
    pub name: String,
    /// Some providers send the arguments as text, which may not be JSON.
    pub arguments: Result<Value, String>,
}

impl Provider {
    fn spec(self) -> (Wire, &'static str) {
        match self {
            Self::Anthropic => (Wire::Messages, "https://api.anthropic.com/v1/messages"),
            Self::OpenAi => (Wire::Responses, "https://api.openai.com/v1/responses"),
            Self::Gemini => (
                Wire::Chat,
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            ),
            Self::Mistral => (Wire::Chat, "https://api.mistral.ai/v1/chat/completions"),
            Self::OpenRouter => (Wire::Chat, "https://openrouter.ai/api/v1/chat/completions"),
        }
    }

    /// The name used in the store, and as the default name of its key.
    pub fn name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::Mistral => "mistral",
            Self::OpenRouter => "openrouter",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Anthropic, Self::OpenAi, Self::Gemini, Self::Mistral, Self::OpenRouter]
            .into_iter()
            .find(|p| p.name() == name)
    }

    /// The conversation's first entries.
    pub fn opening(self, instructions: &str, message: &str) -> Vec<Value> {
        let mut history = Vec::new();
        // The other two formats carry the instructions outside the conversation.
        if self.spec().0 == Wire::Chat && !instructions.trim().is_empty() {
            history.push(json!({ "role": "system", "content": instructions }));
        }
        history.push(json!({ "role": "user", "content": message }));
        history
    }

    pub fn request(self, model: &str, instructions: &str, tools: &[Tool], history: &[Value]) -> Value {
        let wire = self.spec().0;
        let mut body = match wire {
            Wire::Messages => json!({ "model": model, "max_tokens": MAX_TOKENS, "messages": history }),
            // Nothing is kept at OpenAI: the model's reasoning comes back
            // encrypted instead, and travels with the conversation.
            Wire::Responses => json!({
                "model": model, "input": history, "store": false, "include": ["reasoning.encrypted_content"],
            }),
            Wire::Chat => json!({ "model": model, "messages": history }),
        };
        if !instructions.trim().is_empty() {
            match wire {
                Wire::Messages => body["system"] = json!(instructions),
                Wire::Responses => body["instructions"] = json!(instructions),
                Wire::Chat => {}
            }
        }
        if !tools.is_empty() {
            body["tools"] = tools
                .iter()
                .map(|t| match wire {
                    Wire::Messages => {
                        json!({ "name": t.name, "description": t.description, "input_schema": t.params })
                    }
                    Wire::Responses => json!({
                        "type": "function", "name": t.name, "description": t.description,
                        "parameters": t.params, "strict": false,
                    }),
                    Wire::Chat => json!({ "type": "function", "function": {
                        "name": t.name, "description": t.description, "parameters": t.params,
                    } }),
                })
                .collect();
        }
        body
    }

    pub fn parse(self, reply: &Value) -> Result<Turn, String> {
        match self.spec().0 {
            Wire::Messages => parse_messages(reply),
            Wire::Responses => parse_responses(reply),
            Wire::Chat => parse_chat(reply),
        }
    }

    /// The conversation entries that answer the calls of one turn, in order.
    pub fn results(self, results: &[(String, Result<String, String>)]) -> Vec<Value> {
        // Only Anthropic's format can mark an error; elsewhere the text says so.
        let text = |r: &Result<String, String>| match r {
            Ok(s) => s.clone(),
            Err(e) => format!("Error: {e}"),
        };
        match self.spec().0 {
            Wire::Messages => {
                let blocks: Vec<Value> = results
                    .iter()
                    .map(|(id, r)| {
                        let (Ok(content) | Err(content)) = r;
                        json!({ "type": "tool_result", "tool_use_id": id, "content": content, "is_error": r.is_err() })
                    })
                    .collect();
                vec![json!({ "role": "user", "content": blocks })]
            }
            Wire::Responses => results
                .iter()
                .map(|(id, r)| json!({ "type": "function_call_output", "call_id": id, "output": text(r) }))
                .collect(),
            Wire::Chat => results
                .iter()
                .map(|(id, r)| json!({ "role": "tool", "tool_call_id": id, "content": text(r) }))
                .collect(),
        }
    }

    /// One call to the provider's API with the owner's key.
    pub fn call(self, key: &str, body: &Value) -> Result<Value, String> {
        let (status, reply) = self.post(key, body)?;
        // Models that do not reason refuse the request for encrypted reasoning.
        let refused = |r: &Value| reason(r).to_lowercase().contains("encrypted content");
        let (status, reply) = if status == 400 && body.get("include").is_some() && refused(&reply) {
            let mut plain = body.clone();
            plain.as_object_mut().map(|b| b.remove("include"));
            self.post(key, &plain)?
        } else {
            (status, reply)
        };
        let (name, reason) = (self.name(), reason(&reply));
        match status {
            200 => Ok(reply),
            401 | 403 => Err(format!("{name} refused the key: {reason}")),
            404 => Err(format!("{name} does not know this model: {reason}")),
            429 | 503 | 529 => Err(format!("{name} is busy or your limit there is reached: {reason}")),
            _ => Err(format!("{name} answered {status}: {reason}")),
        }
    }

    // ring, not aws-lc, as in the auth crate: it builds on the 32-bit ARM host.
    #[allow(deprecated)]
    fn post(self, key: &str, body: &Value) -> Result<(u16, Value), String> {
        let (wire, url) = self.spec();
        let name = self.name();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(CALL_TIMEOUT))
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .into();
        let request = agent.post(url).header("content-type", "application/json");
        let request = if wire == Wire::Messages {
            request.header("x-api-key", key.trim()).header("anthropic-version", "2023-06-01")
        } else {
            request.header("authorization", format!("Bearer {}", key.trim()))
        };
        let mut response = request
            .send(body.to_string())
            .map_err(|e| format!("cannot reach {name}: {e}"))?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("cannot read {name}'s answer: {e}"))?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
    }
}

/// The provider's own words about an error. Gemini wraps the object in a list,
/// and Mistral puts the message at the top.
fn reason(reply: &Value) -> &str {
    let reply = reply.get(0).unwrap_or(reply);
    reply["error"]["message"]
        .as_str()
        .or_else(|| reply["message"].as_str())
        .unwrap_or("no reason given")
}

const CUT_OFF: &str = "the answer was too long and was cut off";
const DECLINED: &str = "the model declined to answer this";

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn string(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn parse_messages(reply: &Value) -> Result<Turn, String> {
    match string(&reply["stop_reason"]).as_str() {
        "end_turn" | "stop_sequence" | "tool_use" => {}
        "max_tokens" => return Err(CUT_OFF.into()),
        "refusal" => return Err(DECLINED.into()),
        other => return Err(format!("the model stopped unexpectedly ({other})")),
    }
    let content = list(&reply["content"]);
    Ok(Turn {
        text: content.iter().filter_map(|b| b["text"].as_str()).collect(),
        calls: content
            .iter()
            .filter(|b| b["type"] == "tool_use")
            .map(|b| Call { id: string(&b["id"]), name: string(&b["name"]), arguments: Ok(b["input"].clone()) })
            .collect(),
        replay: vec![json!({ "role": "assistant", "content": content })],
        input_tokens: reply["usage"]["input_tokens"].as_u64().unwrap_or(0),
        output_tokens: reply["usage"]["output_tokens"].as_u64().unwrap_or(0),
    })
}

fn parse_responses(reply: &Value) -> Result<Turn, String> {
    match string(&reply["status"]).as_str() {
        "completed" => {}
        "incomplete" if reply["incomplete_details"]["reason"] == "max_output_tokens" => return Err(CUT_OFF.into()),
        "incomplete" => return Err(DECLINED.into()),
        other => return Err(format!("the model stopped unexpectedly ({other}): {}", reason(reply))),
    }
    let output = list(&reply["output"]);
    let parts = || output.iter().filter(|i| i["type"] == "message").flat_map(|i| list(&i["content"]));
    if parts().any(|p| p["type"] == "refusal") {
        return Err(DECLINED.into());
    }
    Ok(Turn {
        text: parts().filter_map(|p| p["text"].as_str()).collect(),
        calls: output
            .iter()
            .filter(|i| i["type"] == "function_call")
            .map(|i| Call { id: string(&i["call_id"]), name: string(&i["name"]), arguments: from_text(&i["arguments"]) })
            .collect(),
        replay: output.to_vec(),
        input_tokens: reply["usage"]["input_tokens"].as_u64().unwrap_or(0),
        output_tokens: reply["usage"]["output_tokens"].as_u64().unwrap_or(0),
    })
}

fn parse_chat(reply: &Value) -> Result<Turn, String> {
    let choice = &reply["choices"][0];
    let message = &choice["message"];
    match string(&choice["finish_reason"]).as_str() {
        "stop" | "tool_calls" => {}
        "length" => return Err(CUT_OFF.into()),
        "content_filter" => return Err(DECLINED.into()),
        other => return Err(format!("the model stopped unexpectedly ({other}): {}", reason(reply))),
    }
    // The text is a string, or a list of parts from some models.
    let text = message["content"].as_str().map(str::to_string).unwrap_or_else(|| {
        list(&message["content"]).iter().filter_map(|p| p["text"].as_str()).collect()
    });
    Ok(Turn {
        text,
        calls: list(&message["tool_calls"])
            .iter()
            .map(|c| Call {
                id: string(&c["id"]),
                name: string(&c["function"]["name"]),
                arguments: from_text(&c["function"]["arguments"]),
            })
            .collect(),
        // Unchanged, because Gemini signs its tool calls in extra fields.
        replay: vec![message.clone()],
        input_tokens: reply["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
        output_tokens: reply["usage"]["completion_tokens"].as_u64().unwrap_or(0),
    })
}

fn from_text(arguments: &Value) -> Result<Value, String> {
    match arguments {
        Value::String(s) if s.trim().is_empty() => Ok(json!({})),
        Value::String(s) => serde_json::from_str(s).map_err(|e| format!("the arguments are not valid JSON: {e}")),
        Value::Null => Ok(json!({})),
        other => Ok(other.clone()),
    }
}
