//! The MCP endpoint (Streamable HTTP, JSON responses only). A caller sees and
//! may call only the tools their role allows.

use serde_json::{Map, Value, json};

use crate::access::{Caller, Role};

const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

const INSTRUCTIONS: &str = "botforge keeps bots on a home server. A bot is a name, instructions \
and tools; each tool is a Lua script that runs in a sandbox. Start with list_bots. To give a bot \
a tool, write it with define_tool, then try it with test_tool before relying on it.";

const TOOL_CONTRACT: &str = "Lua 5.4 source that defines a global function handler(ctx, params) \
and returns the result: a string, a number, a boolean or a table (sent back as JSON). params is a \
table of the call's arguments; ctx has bot, tool and caller. Available: the table, string, math \
and utf8 libraries and print (its lines come back from test_tool). Not available: files, the \
operating system, the network, require or load. Each call has a fresh state, at most 16 MB of \
memory and 2 seconds.";

struct Tool {
    name: &'static str,
    description: &'static str,
    role: Role,
    schema: fn() -> Value,
    read_only: bool,
    destructive: bool,
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": properties, "required": required, "additionalProperties": false })
}

const NAME_RULE: &str = "lowercase letters, digits and _, starting with a letter (at most 40)";

fn tools() -> Vec<Tool> {
    vec![
        Tool {
            name: "list_bots",
            description: "The bots on this server, with their instructions and tool names.",
            role: Role::Reader,
            schema: || object(json!({}), &[]),
            read_only: true,
            destructive: false,
        },
        Tool {
            name: "create_bot",
            description: "Create a bot. Its instructions are what it is for and how it behaves.",
            role: Role::Admin,
            schema: || object(json!({
                "name": { "type": "string", "description": format!("The bot's name: {NAME_RULE}") },
                "instructions": { "type": "string", "description": "The bot's instructions (system prompt)" }
            }), &["name"]),
            read_only: false,
            destructive: false,
        },
        Tool {
            name: "set_instructions",
            description: "Replace a bot's instructions.",
            role: Role::Admin,
            schema: || object(json!({
                "bot": { "type": "string" },
                "instructions": { "type": "string" }
            }), &["bot", "instructions"]),
            read_only: false,
            destructive: false,
        },
        Tool {
            name: "delete_bot",
            description: "Delete a bot and all its tools. Cannot be undone.",
            role: Role::Admin,
            schema: || object(json!({ "bot": { "type": "string" } }), &["bot"]),
            read_only: false,
            destructive: true,
        },
        Tool {
            name: "define_tool",
            description: "Give a bot a tool, or replace the tool of the same name. The source is checked before it is stored.",
            role: Role::Admin,
            schema: || object(json!({
                "bot": { "type": "string" },
                "name": { "type": "string", "description": format!("The tool's name: {NAME_RULE}") },
                "description": { "type": "string", "description": "What the tool does, for whoever calls it" },
                "params": { "type": "object", "description": "JSON Schema of the arguments, with \"type\": \"object\"; default: no arguments" },
                "source": { "type": "string", "description": TOOL_CONTRACT }
            }), &["bot", "name", "description", "source"]),
            read_only: false,
            destructive: false,
        },
        Tool {
            name: "list_tools",
            description: "A bot's tools: name, description and argument schema.",
            role: Role::Reader,
            schema: || object(json!({ "bot": { "type": "string" } }), &["bot"]),
            read_only: true,
            destructive: false,
        },
        Tool {
            name: "get_tool",
            description: "One tool, including its Lua source.",
            role: Role::Reader,
            schema: || object(json!({ "bot": { "type": "string" }, "name": { "type": "string" } }), &["bot", "name"]),
            read_only: true,
            destructive: false,
        },
        Tool {
            name: "delete_tool",
            description: "Remove a tool from a bot. Cannot be undone.",
            role: Role::Admin,
            schema: || object(json!({ "bot": { "type": "string" }, "name": { "type": "string" } }), &["bot", "name"]),
            read_only: false,
            destructive: true,
        },
        Tool {
            name: "test_tool",
            description: "Run one of a bot's tools in the sandbox with the given arguments, and return its result, printed lines and time taken.",
            role: Role::Admin,
            schema: || object(json!({
                "bot": { "type": "string" },
                "name": { "type": "string" },
                "arguments": { "type": "object", "description": "The tool's arguments, matching its params schema" }
            }), &["bot", "name"]),
            read_only: false,
            destructive: false,
        },
        Tool {
            name: "set_key",
            description: "Store an API key (e.g. for a model provider) in your space, or replace the one of the same name. It is kept encrypted and can never be read back over MCP; your bots' model calls use it. Lua tools never see it.",
            role: Role::Admin,
            schema: || object(json!({
                "name": { "type": "string", "description": format!("The key's name, e.g. anthropic: {NAME_RULE}") },
                "value": { "type": "string", "description": "The key itself" }
            }), &["name", "value"]),
            read_only: false,
            destructive: false,
        },
        Tool {
            name: "list_keys",
            description: "Your stored API keys: name, last 4 characters and when it was set. Never the keys themselves.",
            role: Role::Reader,
            schema: || object(json!({}), &[]),
            read_only: true,
            destructive: false,
        },
        Tool {
            name: "delete_key",
            description: "Delete one of your stored API keys. Cannot be undone.",
            role: Role::Admin,
            schema: || object(json!({ "name": { "type": "string" } }), &["name"]),
            read_only: false,
            destructive: true,
        },
        Tool {
            name: "activity",
            description: "What happened on this server, newest first: bots and tools created, changed, deleted and run, by whom, and whether it worked.",
            role: Role::Reader,
            schema: || object(json!({
                "bot": { "type": "string", "description": "Only this bot's activity" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "How many (default 20)" }
            }), &[]),
            read_only: true,
            destructive: false,
        },
    ]
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Handle one JSON-RPC message. `call` runs a tool the caller may use.
/// `None` means the message was a notification and gets no answer.
pub fn handle(
    msg: &Value,
    caller: &Caller,
    call: impl FnOnce(&str, &Map<String, Value>) -> Result<Value, String>,
) -> Option<Value> {
    let method = msg["method"].as_str().unwrap_or("");
    let id = msg.get("id").filter(|id| !id.is_null())?;
    Some(match method {
        "initialize" => {
            let asked = msg["params"]["protocolVersion"].as_str().unwrap_or("");
            let version = if PROTOCOL_VERSIONS.contains(&asked) { asked } else { PROTOCOL_VERSIONS[0] };
            rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "botforge", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "ping" => rpc_result(id, json!({})),
        "tools/list" => {
            let list: Vec<Value> = tools()
                .iter()
                .filter(|t| caller.role >= t.role)
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": (t.schema)(),
                        "annotations": {
                            "readOnlyHint": t.read_only,
                            "destructiveHint": t.destructive,
                            "openWorldHint": false,
                        },
                    })
                })
                .collect();
            rpc_result(id, json!({ "tools": list }))
        }
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let Some(tool) = tools().into_iter().find(|t| t.name == name) else {
                return Some(rpc_error(id, -32602, &format!("unknown tool {name}")));
            };
            let args = match &msg["params"]["arguments"] {
                Value::Object(m) => m.clone(),
                Value::Null => Map::new(),
                _ => return Some(rpc_error(id, -32602, "arguments must be an object")),
            };
            let outcome = if caller.role >= tool.role {
                call(name, &args)
            } else {
                Err("forbidden: your role may not do this".into())
            };
            rpc_result(
                id,
                match outcome {
                    Ok(v) => json!({
                        "content": [{ "type": "text", "text": v.to_string() }],
                        "structuredContent": v,
                        "isError": false,
                    }),
                    Err(e) => json!({ "content": [{ "type": "text", "text": e }], "isError": true }),
                },
            )
        }
        _ => rpc_error(id, -32601, &format!("method not found: {method}")),
    })
}
