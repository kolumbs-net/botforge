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
