//! What each MCP tool does. Every call gets the caller and its arguments and
//! returns a JSON result or an error message for the caller to read.

use std::sync::Mutex;

use serde_json::{Map, Value, json};

use crate::access::Caller;
use crate::lua;
use crate::store::Store;

const MAX_ACTIVITY: u32 = 200;
const MAX_SOURCE: usize = 64 * 1024;

pub fn call(name: &str, args: &Map<String, Value>, caller: &Caller, store: &Mutex<Store>) -> Result<Value, String> {
    let a = Args(args);
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    match name {
        "list_bots" => Ok(json!({ "bots": lock().bots()? })),
        "create_bot" => {
            let bot = a.name("name")?;
            let instructions = a.opt_str("instructions")?.unwrap_or_default();
            logged(store, caller, name, Some(&bot), || {
                lock().create_bot(&bot, &instructions)?;
                Ok((json!({ "created": bot }), String::new()))
            })
        }
        "set_instructions" => {
            let bot = a.name("bot")?;
            let instructions = a.str("instructions")?;
            logged(store, caller, name, Some(&bot), || {
                lock().set_instructions(&bot, &instructions)?;
                Ok((json!({ "updated": bot }), String::new()))
            })
        }
        "delete_bot" => {
            let bot = a.name("bot")?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_bot(&bot)?;
                Ok((json!({ "deleted": bot }), String::new()))
            })
        }
        "define_tool" => {
            let bot = a.name("bot")?;
            let tool = a.name("name")?;
            let description = a.str("description")?;
            let source = a.str("source")?;
            let params = a.opt_value("params").unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            logged(store, caller, name, Some(&bot), || {
                if source.len() > MAX_SOURCE {
                    return Err(format!("source is over {MAX_SOURCE} bytes"));
                }
                check_schema(&params)?;
                lua::check(&source)?;
                lock().put_tool(&bot, &tool, &description, &params, &source, &caller.email)?;
                Ok((json!({ "defined": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "list_tools" => Ok(json!({ "tools": lock().tools(&a.name("bot")?)? })),
        "get_tool" => Ok(json!({ "tool": lock().tool(&a.name("bot")?, &a.name("name")?)? })),
        "delete_tool" => {
            let bot = a.name("bot")?;
            let tool = a.name("name")?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_tool(&bot, &tool)?;
                Ok((json!({ "deleted": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "test_tool" => {
            let bot = a.name("bot")?;
            let tool = a.name("name")?;
            let arguments = a.opt_value("arguments").unwrap_or_else(|| json!({}));
            logged(store, caller, name, Some(&bot), || {
                let stored = lock().tool(&bot, &tool)?;
                check_arguments(&stored.params, &arguments)?;
                let ctx = json!({ "bot": bot, "tool": tool, "caller": caller.email });
                // The lock is not held while the tool runs.
                let source = stored.source.unwrap_or_default();
                let outcome = lua::run(&source, &ctx, &arguments).map_err(|e| format!("tool {tool} failed: {e}"))?;
                let detail = format!("tool {tool}({arguments}) → {}", outcome.result);
                Ok((serde_json::to_value(outcome).map_err(|e| e.to_string())?, detail))
            })
        }
        "activity" => {
            let bot = a.opt_name("bot")?;
            let limit = a.opt_u32("limit")?.unwrap_or(20).clamp(1, MAX_ACTIVITY);
            Ok(json!({ "activity": lock().activity(bot.as_deref(), limit)? }))
        }
        _ => Err(format!("unknown tool {name}")),
    }
}

/// Run a change and write it to the activity log, whether it worked or not.
fn logged(
    store: &Mutex<Store>,
    caller: &Caller,
    op: &str,
    bot: Option<&str>,
    f: impl FnOnce() -> Result<(Value, String), String>,
) -> Result<Value, String> {
    let outcome = f();
    let (ok, detail) = match &outcome {
        Ok((_, d)) => (true, d.clone()),
        Err(e) => (false, e.clone()),
    };
    store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(&caller.email, op, bot, ok, &detail);
    outcome.map(|(v, _)| v)
}

struct Args<'a>(&'a Map<String, Value>);

impl Args<'_> {
    fn opt_str(&self, key: &str) -> Result<Option<String>, String> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("{key} must be a string")),
        }
    }

    fn str(&self, key: &str) -> Result<String, String> {
        self.opt_str(key)?.ok_or_else(|| format!("{key} is required"))
    }

    fn opt_name(&self, key: &str) -> Result<Option<String>, String> {
        match self.opt_str(key)? {
            None => Ok(None),
            Some(s) if valid_name(&s) => Ok(Some(s)),
            Some(s) => Err(format!(
                "{key} {s:?} is not a valid name: lowercase letters, digits and _, starting with a letter, at most 40"
            )),
        }
    }

    fn name(&self, key: &str) -> Result<String, String> {
        self.opt_name(key)?.ok_or_else(|| format!("{key} is required"))
    }

    fn opt_value(&self, key: &str) -> Option<Value> {
        self.0.get(key).filter(|v| !v.is_null()).cloned()
    }

    fn opt_u32(&self, key: &str) -> Result<Option<u32>, String> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| format!("{key} must be a positive integer")),
        }
    }
}

/// Bot and tool names become function names for the model later, so they are
/// kept to what every provider accepts.
fn valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('a'..='z'))
        && s.len() <= 40
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

fn check_schema(schema: &Value) -> Result<(), String> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err("params must be a JSON Schema with \"type\": \"object\"".into());
    }
    if schema.get("properties").is_some_and(|p| !p.is_object()) {
        return Err("params.properties must be an object".into());
    }
    if schema
        .get("required")
        .is_some_and(|r| !r.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
    {
        return Err("params.required must be a list of names".into());
    }
    Ok(())
}

/// A light check of the arguments against the tool's schema: an object, the
/// required fields present, and top-level fields of the declared JSON type.
fn check_arguments(schema: &Value, args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err("arguments must be an object".into());
    };
    for field in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if !obj.contains_key(field) {
            return Err(format!("argument {field} is required"));
        }
    }
    let Some(props) = schema["properties"].as_object() else {
        return Ok(());
    };
    for (key, value) in obj {
        let Some(want) = props.get(key).and_then(|p| p["type"].as_str()) else {
            continue;
        };
        let fits = match want {
            "string" => value.is_string(),
            "number" => value.is_number(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            _ => true,
        };
        if !fits {
            return Err(format!("argument {key} must be of type {want}"));
        }
    }
    Ok(())
}
