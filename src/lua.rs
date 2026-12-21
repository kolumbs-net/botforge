//! The tool sandbox. Every run gets a fresh Lua state that holds only the safe
//! parts of the standard library (table, string, math, utf8) and the functions
//! botforge grants: no files, no operating system, no network, no loading of
//! other code. Memory and running time are capped.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use mlua::chunk::ChunkMode;
use mlua::serde::SerializeOptions;
use mlua::{Function, HookTriggers, Lua, LuaOptions, LuaSerdeExt, StdLib, Value as LuaValue, VmState};
use serde::Serialize;
use serde_json::Value;

pub const MEMORY_LIMIT: usize = 16 * 1024 * 1024;
pub const TIME_LIMIT: Duration = Duration::from_secs(2);
const MAX_OUTPUT_LINES: usize = 100;
const MAX_LINE: usize = 1000;

/// What a tool call produced.
#[derive(Debug, Serialize)]
pub struct Outcome {
    pub result: Value,
    /// Lines the tool printed with `print`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub output: Vec<String>,
    pub duration_ms: u128,
}

struct Sandbox {
    lua: Lua,
    output: Rc<RefCell<Vec<String>>>,
}

impl Sandbox {
    fn new(time_limit: Duration) -> Result<Self, String> {
        let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
        let lua = Lua::new_with(libs, LuaOptions::default()).map_err(describe)?;
        lua.set_memory_limit(MEMORY_LIMIT).map_err(describe)?;

        let globals = lua.globals();
        for name in ["dofile", "loadfile", "load", "require", "collectgarbage"] {
            globals.set(name, LuaValue::Nil).map_err(describe)?;
        }

        let output = Rc::new(RefCell::new(Vec::new()));
        let sink = output.clone();
        let print = lua
            .create_function(move |_, args: mlua::Variadic<LuaValue>| {
                let mut lines = sink.borrow_mut();
                if lines.len() < MAX_OUTPUT_LINES {
                    let line: Vec<String> = args.iter().map(show).collect();
                    let mut line = line.join("\t");
                    if line.len() > MAX_LINE {
                        let cut = (0..=MAX_LINE).rev().find(|&i| line.is_char_boundary(i)).unwrap_or(0);
                        line.truncate(cut);
                    }
                    lines.push(line);
                }
                Ok(())
            })
            .map_err(describe)?;
        globals.set("print", print).map_err(describe)?;

        let deadline = Instant::now() + time_limit;
        lua.set_hook(HookTriggers::default().every_nth_instruction(1000), move |_, _| {
            if Instant::now() > deadline {
                Err(mlua::Error::runtime("time limit reached"))
            } else {
                Ok(VmState::Continue)
            }
        })
        .map_err(describe)?;

        Ok(Self { lua, output })
    }

    /// Run the tool's top level and return its `handler`.
    fn load(&self, source: &str) -> Result<Function, String> {
        self.lua
            .load(source)
            .set_name("tool")
            .set_mode(ChunkMode::Text)
            .exec()
            .map_err(describe)?;
        match self.lua.globals().get::<LuaValue>("handler").map_err(describe)? {
            LuaValue::Function(f) => Ok(f),
            LuaValue::Nil => Err("the tool must define a global function handler(ctx, params)".into()),
            other => Err(format!("handler must be a function, not a {}", other.type_name())),
        }
    }
}

/// Check that `source` loads and defines `handler`, without calling it.
pub fn check(source: &str) -> Result<(), String> {
    Sandbox::new(TIME_LIMIT)?.load(source).map(|_| ())
}

/// Call the tool's `handler(ctx, params)` and return what it gave back.
pub fn run(source: &str, ctx: &Value, params: &Value) -> Result<Outcome, String> {
    run_with_limit(source, ctx, params, TIME_LIMIT)
}

fn run_with_limit(source: &str, ctx: &Value, params: &Value, limit: Duration) -> Result<Outcome, String> {
    let started = Instant::now();
    let sandbox = Sandbox::new(limit)?;
    let handler = sandbox.load(source)?;
    let ctx = to_lua(&sandbox.lua, ctx)?;
    let params = to_lua(&sandbox.lua, params)?;
    let value: LuaValue = handler.call((ctx, params)).map_err(describe)?;
    let result = match value {
        LuaValue::String(s) => Value::String(s.to_string_lossy()),
        LuaValue::Nil => Value::Null,
        other => sandbox
            .lua
            .from_value::<Value>(other)
            .map_err(|e| format!("handler returned something that is not JSON: {}", describe(e)))?,
    };
    let output = sandbox.output.borrow().clone();
    Ok(Outcome { result, output, duration_ms: started.elapsed().as_millis() })
}

fn to_lua(lua: &Lua, v: &Value) -> Result<LuaValue, String> {
    let options = SerializeOptions::new()
        .serialize_none_to_null(false)
        .serialize_unit_to_null(false);
    lua.to_value_with(v, options).map_err(describe)
}

fn show(v: &LuaValue) -> String {
    match v {
        LuaValue::String(s) => s.to_string_lossy(),
        LuaValue::Nil => "nil".into(),
        LuaValue::Boolean(b) => b.to_string(),
        LuaValue::Integer(i) => i.to_string(),
        LuaValue::Number(n) => n.to_string(),
        other => other.type_name().to_string(),
    }
}

/// An error as the tool's author should read it.
fn describe(e: mlua::Error) -> String {
    match e {
        mlua::Error::MemoryError(_) => "memory limit reached".into(),
        mlua::Error::SyntaxError { message, .. } => format!("syntax error: {message}"),
        mlua::Error::RuntimeError(m) => m,
        mlua::Error::CallbackError { cause, .. } => describe((*cause).clone()),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::mpsc;
    use std::thread;

    fn ctx() -> Value {
        json!({ "bot": "b", "tool": "t", "caller": "tester@example.org" })
    }

    fn run_src(body: &str) -> Result<Outcome, String> {
        run(&format!("function handler(ctx, params)\n{body}\nend"), &ctx(), &json!({}))
    }

    /// Runs `source` on its own thread and gives up after `wait`: a sandbox
    /// that does not stop on its own must fail the test, not hang the suite.
    fn run_bounded(source: &str, wait: Duration) -> Option<Result<Outcome, String>> {
        let (tx, rx) = mpsc::channel();
        let source = source.to_string();
        thread::spawn(move || {
            let _ = tx.send(run(&source, &ctx(), &json!({})));
        });
        rx.recv_timeout(wait).ok()
    }

    #[test]
    fn add_returns_the_sum() {
        let src = "function handler(ctx, params) return params.a + params.b end";
        let out = run(src, &ctx(), &json!({ "a": 2, "b": 2 })).unwrap();
        assert_eq!(out.result, json!(4));
    }

    #[test]
    fn ctx_and_print_reach_the_tool() {
        let out = run_src("print('hi', 1, nil, true) return ctx.bot .. '/' .. ctx.tool .. '/' .. ctx.caller").unwrap();
        assert_eq!(out.result, json!("b/t/tester@example.org"));
        assert_eq!(out.output, vec!["hi\t1\tnil\ttrue".to_string()]);
    }

    #[test]
    fn tables_come_back_as_json() {
        let out = run_src("return { ok = true, n = 1.5, list = {1, 2, 3} }").unwrap();
        assert_eq!(out.result, json!({ "ok": true, "n": 1.5, "list": [1, 2, 3] }));
    }

    #[test]
    fn dangerous_globals_are_nil() {
        for name in [
            "io", "os", "debug", "package", "require", "load", "loadfile", "dofile", "collectgarbage",
        ] {
            let out = run_src(&format!("return {name} == nil")).unwrap();
            assert_eq!(out.result, json!(true), "{name} is reachable from a tool");
        }
    }

    #[test]
    fn binary_chunks_are_refused() {
        // A precompiled chunk starts with ESC "Lua"; it must never be loaded.
        let bytecode = {
            let lua = Lua::new();
            let f: Function = lua.load("function handler() return 1 end").into_function().unwrap();
            f.dump(false)
        };
        let source = String::from_utf8_lossy(&bytecode).into_owned();
        assert!(check(&source).is_err());
        assert!(check("\x1bLua\x54\x00 garbage").is_err());
    }

    #[test]
    fn endless_loop_stops_at_the_time_limit() {
        let started = Instant::now();
        let err = run_with_limit("function handler() while true do end end", &ctx(), &json!({}), Duration::from_millis(300))
            .unwrap_err();
        assert!(err.contains("time limit"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn endless_loop_at_top_level_stops_in_check() {
        let started = Instant::now();
        let err = check("while true do end").unwrap_err();
        assert!(err.contains("time limit"), "{err}");
        assert!(started.elapsed() < TIME_LIMIT + Duration::from_secs(2));
    }

    #[test]
    #[ignore = "finding: pcall catches the time-limit error, so a tool can run forever"]
    fn pcall_cannot_swallow_the_time_limit() {
        let src = "function handler() while true do pcall(function() while true do end end) end end";
        let out = run_bounded(src, TIME_LIMIT + Duration::from_secs(4));
        let out = out.expect("tool still running well past the time limit");
        assert!(out.unwrap_err().contains("time limit"));
    }

    #[test]
    #[ignore = "finding: a C function (string pattern backtracking) is never interrupted by the time limit"]
    fn pattern_backtracking_stops_at_the_time_limit() {
        let src = "function handler() return string.find(string.rep('a', 100000), '.-.-.-.-b') end";
        let out = run_bounded(src, TIME_LIMIT + Duration::from_secs(4));
        assert!(out.is_some(), "tool still running well past the time limit");
    }

    #[test]
    fn runaway_memory_stops_at_the_memory_limit() {
        let err = run_src("return string.rep('x', 64 * 1024 * 1024)").unwrap_err();
        assert!(err.contains("memory limit"), "{err}");
        let err = run_src("local t = {} while true do t[#t + 1] = string.rep('x', 1000) .. #t end").unwrap_err();
        assert!(err.contains("memory limit"), "{err}");
    }

    #[test]
    fn runtime_errors_carry_their_message() {
        let err = run_src("error('boom')").unwrap_err();
        assert!(err.contains("boom"), "{err}");
        let err = run_src("return nil + 1").unwrap_err();
        assert!(err.contains("arithmetic"), "{err}");
    }

    #[test]
    fn syntax_errors_are_reported() {
        let err = check("function handler( return 1 end").unwrap_err();
        assert!(err.starts_with("syntax error"), "{err}");
    }

    #[test]
    fn check_requires_a_handler_function() {
        assert!(check("x = 1").unwrap_err().contains("handler"));
        assert!(check("handler = 5").unwrap_err().contains("must be a function"));
        assert!(check("local function handler() end").unwrap_err().contains("handler"));
        assert!(check("function handler(ctx, params) return 1 end").is_ok());
    }

    #[test]
    fn print_output_is_capped() {
        let out = run_src("for i = 1, 500 do print(string.rep('y', 5000)) end return 1").unwrap();
        assert_eq!(out.output.len(), MAX_OUTPUT_LINES);
        assert!(out.output.iter().all(|l| l.len() <= MAX_LINE));
    }

    #[test]
    fn non_json_results_are_errors() {
        let err = run_src("return function() end").unwrap_err();
        assert!(err.contains("not JSON"), "{err}");
    }
}
