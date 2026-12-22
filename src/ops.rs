//! What each MCP tool does. Every call gets the caller and its arguments and
//! returns a JSON result or an error message for the caller to read.

use std::sync::Mutex;

use serde_json::{Map, Value, json};

use crate::access::Caller;
use crate::lua;
use crate::store::Store;

const MAX_ACTIVITY: u32 = 200;
const MAX_SOURCE: usize = 64 * 1024;
const MAX_KEY: usize = 4096;
/// Real API keys are long; a short value is a mistake, and its last 4
/// characters would give most of it away.
const MIN_KEY_CHARS: usize = 20;

pub fn call(name: &str, args: &Map<String, Value>, caller: &Caller, store: &Mutex<Store>) -> Result<Value, String> {
    let a = Args(args);
    let me = caller.email.as_str();
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    match name {
        "list_bots" => Ok(json!({ "bots": lock().bots(me)? })),
        "create_bot" => {
            let bot = a.name("name")?;
            let instructions = a.opt_str("instructions")?.unwrap_or_default();
            logged(store, caller, name, Some(&bot), || {
                lock().create_bot(me, &bot, &instructions)?;
                Ok((json!({ "created": bot }), String::new()))
            })
        }
        "set_instructions" => {
            let bot = a.name("bot")?;
            let instructions = a.str("instructions")?;
            logged(store, caller, name, Some(&bot), || {
                lock().set_instructions(me, &bot, &instructions)?;
                Ok((json!({ "updated": bot }), String::new()))
            })
        }
        "delete_bot" => {
            let bot = a.name("bot")?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_bot(me, &bot)?;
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
                lock().put_tool(me, &bot, &tool, &description, &params, &source, &caller.email)?;
                Ok((json!({ "defined": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "list_tools" => Ok(json!({ "tools": lock().tools(me, &a.name("bot")?)? })),
        "get_tool" => Ok(json!({ "tool": lock().tool(me, &a.name("bot")?, &a.name("name")?)? })),
        "delete_tool" => {
            let bot = a.name("bot")?;
            let tool = a.name("name")?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_tool(me, &bot, &tool)?;
                Ok((json!({ "deleted": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "test_tool" => {
            let bot = a.name("bot")?;
            let tool = a.name("name")?;
            let arguments = a.opt_value("arguments").unwrap_or_else(|| json!({}));
            logged(store, caller, name, Some(&bot), || {
                let stored = lock().tool(me, &bot, &tool)?;
                check_arguments(&stored.params, &arguments)?;
                let ctx = json!({ "bot": bot, "tool": tool, "caller": caller.email });
                // The lock is not held while the tool runs.
                let source = stored.source.unwrap_or_default();
                let outcome = lua::run(&source, &ctx, &arguments).map_err(|e| format!("tool {tool} failed: {e}"))?;
                let detail = format!("tool {tool}({arguments}) → {}", outcome.result);
                Ok((serde_json::to_value(outcome).map_err(|e| e.to_string())?, detail))
            })
        }
        "set_key" => {
            let key = a.name("name")?;
            let value = a.str("value")?;
            logged(store, caller, name, None, || {
                if value.trim().chars().count() < MIN_KEY_CHARS || value.len() > MAX_KEY {
                    return Err(format!("a key must be at least {MIN_KEY_CHARS} characters and at most {MAX_KEY} bytes"));
                }
                let last4 = lock().put_key(me, &key, &value)?;
                Ok((json!({ "set": key, "last4": last4 }), format!("key {key}")))
            })
        }
        "list_keys" => Ok(json!({ "keys": lock().keys(me)? })),
        "delete_key" => {
            let key = a.name("name")?;
            logged(store, caller, name, None, || {
                lock().delete_key(me, &key)?;
                Ok((json!({ "deleted": key }), format!("key {key}")))
            })
        }
        "activity" => {
            let bot = a.opt_name("bot")?;
            let limit = a.opt_u32("limit")?.unwrap_or(20).clamp(1, MAX_ACTIVITY);
            Ok(json!({ "activity": lock().activity(me, bot.as_deref(), limit)? }))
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
        .record(&caller.email, &caller.email, op, bot, ok, &detail);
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
            "integer" => value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|f| f.fract() == 0.0),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Role;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    const ADD: &str = "function handler(ctx, params) return params.a + params.b end";

    fn admin() -> Caller {
        Caller { email: "admin@example.org".into(), role: Role::Admin }
    }

    fn store() -> Mutex<Store> {
        Mutex::new(Store::open(":memory:").unwrap())
    }

    fn go(store: &Mutex<Store>, name: &str, args: Value) -> Result<Value, String> {
        call(name, args.as_object().unwrap(), &admin(), store)
    }

    fn add_schema() -> Value {
        json!({
            "type": "object",
            "properties": { "a": { "type": "number" }, "b": { "type": "number" } },
            "required": ["a", "b"]
        })
    }

    /// A store with bot `calculator` and its tool `add`.
    fn calculator() -> Mutex<Store> {
        let s = store();
        go(&s, "create_bot", json!({ "name": "calculator" })).unwrap();
        go(&s, "define_tool", json!({
            "bot": "calculator", "name": "add", "description": "a + b",
            "params": add_schema(), "source": ADD
        }))
        .unwrap();
        s
    }

    fn define(s: &Mutex<Store>, args: Value) -> Result<Value, String> {
        let mut full = json!({ "bot": "calculator", "name": "t", "description": "d", "source": ADD });
        full.as_object_mut().unwrap().extend(args.as_object().unwrap().clone());
        go(s, "define_tool", full)
    }

    fn test_add(s: &Mutex<Store>, arguments: Value) -> Result<Value, String> {
        go(s, "test_tool", json!({ "bot": "calculator", "name": "add", "arguments": arguments }))
    }

    #[test]
    fn define_tool_refuses_source_without_handler() {
        let s = calculator();
        let err = define(&s, json!({ "source": "x = 1" })).unwrap_err();
        assert!(err.contains("handler"), "{err}");
        let err = define(&s, json!({ "source": "function handler( oops" })).unwrap_err();
        assert!(err.contains("syntax error"), "{err}");
        assert!(go(&s, "get_tool", json!({ "bot": "calculator", "name": "t" })).is_err());
    }

    #[test]
    fn define_tool_refuses_oversized_source() {
        let s = calculator();
        let source = format!("{ADD}\n--{}", "x".repeat(MAX_SOURCE));
        assert!(define(&s, json!({ "source": source })).unwrap_err().contains("bytes"));
    }

    #[test]
    fn bad_names_are_refused() {
        let s = calculator();
        let long = "a".repeat(41);
        for bad in ["", "Add", "1add", "_add", "add-one", "add one", "äd", long.as_str()] {
            assert!(define(&s, json!({ "name": bad })).is_err(), "tool name {bad:?} accepted");
            assert!(go(&s, "create_bot", json!({ "name": bad })).is_err(), "bot name {bad:?} accepted");
        }
        assert!(define(&s, json!({ "name": "a".repeat(40) })).is_ok());
        assert!(define(&s, json!({ "name": "a_1" })).is_ok());
        assert!(go(&s, "create_bot", json!({ "name": 5 })).unwrap_err().contains("must be a string"));
        assert!(go(&s, "create_bot", json!({})).unwrap_err().contains("required"));
    }

    #[test]
    fn params_schema_must_be_an_object_schema() {
        let s = calculator();
        for bad in [
            json!({}),
            json!({ "type": "array" }),
            json!({ "type": "object", "properties": [] }),
            json!({ "type": "object", "required": "a" }),
            json!({ "type": "object", "required": [1] }),
            json!("object"),
        ] {
            assert!(define(&s, json!({ "params": bad })).is_err(), "schema {bad} accepted");
        }
        // Without params the tool takes no arguments.
        define(&s, json!({ "name": "noargs", "source": "function handler() return 'ok' end" })).unwrap();
        let out = go(&s, "test_tool", json!({ "bot": "calculator", "name": "noargs" })).unwrap();
        assert_eq!(out["result"], json!("ok"));
    }

    #[test]
    fn define_tool_needs_an_existing_bot() {
        let s = calculator();
        let err = define(&s, json!({ "bot": "nobody" })).unwrap_err();
        assert!(err.contains("no bot named nobody"), "{err}");
    }

    #[test]
    fn define_tool_replaces_a_tool_of_the_same_name() {
        let s = calculator();
        define(&s, json!({ "name": "add", "params": add_schema(), "source": "function handler(c, p) return p.a * p.b end" })).unwrap();
        assert_eq!(test_add(&s, json!({ "a": 3, "b": 4 })).unwrap()["result"], json!(12));
        let tools = go(&s, "list_tools", json!({ "bot": "calculator" })).unwrap();
        assert_eq!(tools["tools"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_tool_adds_two_and_two() {
        let s = calculator();
        let out = test_add(&s, json!({ "a": 2, "b": 2 })).unwrap();
        assert_eq!(out["result"], json!(4));
    }

    #[test]
    fn test_tool_checks_required_arguments() {
        let s = calculator();
        let err = test_add(&s, json!({ "a": 2 })).unwrap_err();
        assert_eq!(err, "argument b is required");
        let err = test_add(&s, json!({})).unwrap_err();
        assert!(err.contains("is required"), "{err}");
        // Omitting arguments altogether is the same as {}.
        let err = go(&s, "test_tool", json!({ "bot": "calculator", "name": "add" })).unwrap_err();
        assert!(err.contains("is required"), "{err}");
    }

    #[test]
    fn test_tool_checks_top_level_types() {
        let s = calculator();
        let err = test_add(&s, json!({ "a": "2", "b": 2 })).unwrap_err();
        assert_eq!(err, "argument a must be of type number");
        let err = test_add(&s, json!({ "a": null, "b": 2 })).unwrap_err();
        assert!(err.contains("must be of type number"), "{err}");
        let err = test_add(&s, json!([2, 2])).unwrap_err();
        assert_eq!(err, "arguments must be an object");
        assert_eq!(test_add(&s, json!({ "a": 1.5, "b": 2 })).unwrap()["result"], json!(3.5));
        // Extra arguments are passed through, unchecked.
        assert_eq!(test_add(&s, json!({ "a": 1, "b": 2, "c": "x" })).unwrap()["result"], json!(3));
    }

    #[test]
    fn integer_arguments() {
        let s = calculator();
        define(&s, json!({
            "name": "inc",
            "params": { "type": "object", "properties": { "n": { "type": "integer" } }, "required": ["n"] },
            "source": "function handler(c, p) return p.n + 1 end"
        }))
        .unwrap();
        let run = |n: Value| go(&s, "test_tool", json!({ "bot": "calculator", "name": "inc", "arguments": { "n": n } }));
        assert_eq!(run(json!(41)).unwrap()["result"], json!(42));
        assert!(run(json!(1.5)).unwrap_err().contains("integer"));
        assert!(run(json!("1")).unwrap_err().contains("integer"));
    }

    #[test]
    fn integer_arguments_accept_whole_floats() {
        let s = calculator();
        define(&s, json!({
            "name": "inc",
            "params": { "type": "object", "properties": { "n": { "type": "integer" } } },
            "source": "function handler(c, p) return p.n end"
        }))
        .unwrap();
        let out = go(&s, "test_tool", json!({ "bot": "calculator", "name": "inc", "arguments": { "n": 2.0 } }));
        assert!(out.is_ok(), "{out:?}");
    }

    #[test]
    fn test_tool_reports_runtime_errors_with_their_message() {
        let s = calculator();
        define(&s, json!({ "name": "boom", "source": "function handler() error('kaput') end" })).unwrap();
        let err = go(&s, "test_tool", json!({ "bot": "calculator", "name": "boom" })).unwrap_err();
        assert!(err.starts_with("tool boom failed:"), "{err}");
        assert!(err.contains("kaput"), "{err}");
    }

    #[test]
    fn test_tool_on_missing_tool_or_bot() {
        let s = calculator();
        let err = go(&s, "test_tool", json!({ "bot": "calculator", "name": "nope" })).unwrap_err();
        assert_eq!(err, "bot calculator has no tool named nope");
        let err = go(&s, "test_tool", json!({ "bot": "nobody", "name": "add" })).unwrap_err();
        assert_eq!(err, "no bot named nobody");
    }

    #[test]
    fn deleting_a_bot_removes_its_tools() {
        let s = calculator();
        go(&s, "delete_bot", json!({ "bot": "calculator" })).unwrap();
        assert!(go(&s, "list_bots", json!({})).unwrap()["bots"].as_array().unwrap().is_empty());
        go(&s, "create_bot", json!({ "name": "calculator" })).unwrap();
        assert!(go(&s, "list_tools", json!({ "bot": "calculator" })).unwrap()["tools"].as_array().unwrap().is_empty());
        assert!(test_add(&s, json!({ "a": 2, "b": 2 })).is_err());
        assert!(go(&s, "delete_bot", json!({ "bot": "calculator2" })).unwrap_err().contains("no bot"));
    }

    #[test]
    fn delete_tool_removes_only_that_tool() {
        let s = calculator();
        define(&s, json!({ "name": "other" })).unwrap();
        go(&s, "delete_tool", json!({ "bot": "calculator", "name": "add" })).unwrap();
        let bots = go(&s, "list_bots", json!({})).unwrap();
        assert_eq!(bots["bots"][0]["tools"], json!(["other"]));
        assert!(go(&s, "delete_tool", json!({ "bot": "calculator", "name": "add" })).is_err());
    }

    #[test]
    fn create_bot_twice_is_refused() {
        let s = calculator();
        let err = go(&s, "create_bot", json!({ "name": "calculator" })).unwrap_err();
        assert_eq!(err, "bot calculator already exists");
    }

    #[test]
    fn activity_logs_successes_and_failures_newest_first() {
        let s = calculator();
        go(&s, "create_bot", json!({ "name": "other" })).unwrap();
        test_add(&s, json!({ "a": 2, "b": 2 })).unwrap();
        test_add(&s, json!({ "a": 2 })).unwrap_err();
        let all = go(&s, "activity", json!({})).unwrap()["activity"].clone();
        let ops: Vec<(&str, bool)> = all
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (a["op"].as_str().unwrap(), a["ok"].as_bool().unwrap()))
            .collect();
        assert_eq!(
            ops,
            vec![("test_tool", false), ("test_tool", true), ("create_bot", true), ("define_tool", true), ("create_bot", true)]
        );
        assert_eq!(all[0]["detail"], json!("argument b is required"));
        assert_eq!(all[0]["caller"], json!("admin@example.org"));
        assert!(all[1]["detail"].as_str().unwrap().contains("→ 4"));

        let mine = go(&s, "activity", json!({ "bot": "other" })).unwrap()["activity"].clone();
        assert_eq!(mine.as_array().unwrap().len(), 1);
        assert_eq!(mine[0]["bot"], json!("other"));

        let two = go(&s, "activity", json!({ "limit": 2 })).unwrap()["activity"].clone();
        assert_eq!(two.as_array().unwrap().len(), 2);
        assert!(go(&s, "activity", json!({ "limit": -1 })).is_err());
        assert!(go(&s, "activity", json!({ "bot": "Bad Name" })).is_err());
    }

    #[test]
    fn activity_detail_is_bounded() {
        let s = calculator();
        define(&s, json!({ "name": "big", "source": "function handler() return string.rep('x', 4 * 1024 * 1024) end" })).unwrap();
        go(&s, "test_tool", json!({ "bot": "calculator", "name": "big" })).unwrap();
        let last = go(&s, "activity", json!({ "limit": 1 })).unwrap()["activity"][0]["detail"].clone();
        let len = last.as_str().unwrap().len();
        assert!(len < 64 * 1024, "activity detail is {len} bytes");
    }

    #[test]
    fn store_is_not_locked_while_a_tool_runs() {
        let s = Arc::new(calculator());
        define(&s, json!({ "name": "spin", "source": "function handler() while true do end end" })).unwrap();
        let runner = {
            let s = s.clone();
            thread::spawn(move || go(&s, "test_tool", json!({ "bot": "calculator", "name": "spin" })))
        };
        thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        go(&s, "list_bots", json!({})).unwrap();
        go(&s, "create_bot", json!({ "name": "meanwhile" })).unwrap();
        assert!(started.elapsed() < Duration::from_millis(500), "store blocked for {:?}", started.elapsed());
        let err = runner.join().unwrap().unwrap_err();
        assert!(err.contains("time limit"), "{err}");
    }
}
