//! The tool sandbox. Every run gets a fresh Lua state that holds only the safe
//! parts of the standard library (table, string, math, utf8) and the functions
//! botforge grants: no files, no operating system, no network, no loading of
//! other code. Memory and running time are capped. The one way out is
//! `db.query`: botforge runs the statement and sends the records back, so the
//! sandbox itself never opens the database. A tool fixes its SQL while it loads,
//! before it is given any input, so what people write can never become SQL.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use mlua::chunk::ChunkMode;
use mlua::serde::SerializeOptions;
use mlua::{Function, HookTriggers, Lua, LuaOptions, LuaSerdeExt, StdLib, Value as LuaValue, VmState};
use serde::Serialize;
use serde_json::{Value, json};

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

const QUERY_TOO_LATE: &str = "db.query cannot be called inside handler, so that nobody's text can become SQL. Put it at the \
top of the script, with ? for each value: local find = db.query(\"SELECT phone FROM contacts WHERE name = ?\"). \
Then call find(params.name) inside handler";
const RUN_TOO_EARLY: &str = "a statement made with db.query can run only inside handler";

struct Sandbox {
    lua: Lua,
    /// Set once the top level has run. From then on the tool has input, so it
    /// may run the statements it has but make no new ones.
    loaded: Rc<Cell<bool>>,
    output: Rc<RefCell<Vec<String>>>,
}

impl Sandbox {
    fn new(time_limit: Duration, line: Line) -> Result<Self, String> {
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

        let loaded = Rc::new(Cell::new(false));
        let making = loaded.clone();
        let query = lua
            .create_function(move |lua, (sql, more): (String, mlua::Variadic<LuaValue>)| {
                if making.get() {
                    return Err(mlua::Error::runtime(QUERY_TOO_LATE));
                }
                if !more.is_empty() {
                    return Err(mlua::Error::runtime("db.query takes only the SQL: pass the values when you call what it returns"));
                }
                let running = making.clone();
                lua.create_function(move |lua, params: mlua::Variadic<LuaValue>| {
                    if !running.get() {
                        return Err(mlua::Error::runtime(RUN_TOO_EARLY));
                    }
                    let params = params.iter().map(plain).collect::<Result<Vec<_>, _>>().map_err(mlua::Error::runtime)?;
                    let records = line.query(&sql, &params).map_err(mlua::Error::runtime)?;
                    to_lua(lua, &records).map_err(mlua::Error::runtime)
                })
            })
            .map_err(describe)?;
        lua.create_table().and_then(|db| db.set("query", query).and_then(|()| globals.set("db", db))).map_err(describe)?;

        let deadline = Instant::now() + time_limit;
        lua.set_hook(HookTriggers::default().every_nth_instruction(1000), move |_, _| {
            if Instant::now() > deadline {
                Err(mlua::Error::runtime("time limit reached"))
            } else {
                Ok(VmState::Continue)
            }
        })
        .map_err(describe)?;

        Ok(Self { lua, loaded, output })
    }

    /// Run the tool's top level and return its `handler`.
    fn load(&self, source: &str) -> Result<Function, String> {
        self.lua
            .load(source)
            .set_name("tool")
            .set_mode(ChunkMode::Text)
            .exec()
            .map_err(describe)?;
        self.loaded.set(true);
        match self.lua.globals().get::<LuaValue>("handler").map_err(describe)? {
            LuaValue::Function(f) => Ok(f),
            LuaValue::Nil => Err("the tool must define a global function handler(ctx, params)".into()),
            other => Err(format!("handler must be a function, not a {}", other.type_name())),
        }
    }
}

/// Check that `source` loads and defines `handler`, without calling it.
pub fn check(source: &str) -> Result<(), String> {
    isolated(TIME_LIMIT, None, |line| Sandbox::new(TIME_LIMIT, line)?.load(source).map(|_| json!(null))).map(|_| ())
}

/// Call the tool's `handler(ctx, params)` and return what it gave back. `db`
/// answers its queries; without one they are refused.
pub fn run(source: &str, ctx: &Value, params: &Value, db: Option<Query>) -> Result<Outcome, String> {
    run_with_limit(source, ctx, params, db, TIME_LIMIT)
}

fn run_with_limit(source: &str, ctx: &Value, params: &Value, db: Option<Query>, limit: Duration) -> Result<Outcome, String> {
    let started = Instant::now();
    let v = isolated(limit, db, |line| {
        let sandbox = Sandbox::new(limit, line)?;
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
        Ok(json!({ "result": result, "output": output }))
    })?;
    let output = v["output"]
        .as_array()
        .map(|a| a.iter().filter_map(|l| l.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    Ok(Outcome { result: v["result"].clone(), output, duration_ms: started.elapsed().as_millis() })
}

/// How long past the limit a sandbox may take before it is killed. Within the
/// limit the instruction hook stops ordinary Lua code with a readable error;
/// the kill catches what the hook cannot: code that keeps catching that error
/// with `pcall`, and long-running C functions such as pattern matching.
const KILL_GRACE: Duration = Duration::from_secs(1);

/// What a running tool asks of botforge: a statement and its values, answered
/// with the records.
pub type Query<'a> = &'a mut dyn FnMut(&str, &[Value]) -> Result<Value, String>;

/// The child's two pipes to botforge. Each message is one line of JSON: the
/// child sends any number of queries, each answered before it goes on, and
/// then what it produced.
#[derive(Clone, Copy)]
struct Line {
    from_parent: libc::c_int,
    to_parent: libc::c_int,
}

impl Line {
    fn send(self, message: &Value) -> bool {
        write_all(self.to_parent, format!("{message}\n").as_bytes())
    }

    fn query(self, sql: &str, params: &[Value]) -> Result<Value, String> {
        let lost = || "botforge did not answer".to_string();
        if !self.send(&json!({ "query": sql, "params": params })) {
            return Err(lost());
        }
        let mut answer = Vec::new();
        while answer.last() != Some(&b'\n') {
            match read_some(self.from_parent) {
                Some(bytes) if !bytes.is_empty() => answer.extend(bytes),
                _ => return Err(lost()),
            }
        }
        outcome(serde_json::from_slice(&answer).map_err(|_| lost())?)
    }
}

fn message(outcome: Result<Value, String>) -> Value {
    match outcome {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "err": e }),
    }
}

fn outcome(mut message: Value) -> Result<Value, String> {
    match message["err"].as_str() {
        Some(e) => Err(e.to_string()),
        None => Ok(message["ok"].take()),
    }
}

/// Run `f` in a forked child process and return what it produced. The child is
/// killed once `limit` plus [`KILL_GRACE`] has passed, and the kernel stops it
/// on CPU time as well, so no tool can outlive its limit. The child holds no
/// file: its queries are answered here, by `db`.
fn isolated(limit: Duration, mut db: Option<Query>, f: impl FnOnce(Line) -> Result<Value, String>) -> Result<Value, String> {
    let (mut up, mut down) = ([0; 2], [0; 2]);
    // SAFETY: plain POSIX calls. The child only runs the Lua sandbox, talks over
    // its pipes and leaves with `_exit`, touching no state shared with the
    // parent's other threads.
    unsafe {
        if libc::pipe(up.as_mut_ptr()) != 0 {
            return Err("cannot start the sandbox".into());
        }
        if libc::pipe(down.as_mut_ptr()) != 0 {
            close_all(&up);
            return Err("cannot start the sandbox".into());
        }
        let pid = libc::fork();
        if pid < 0 {
            close_all(&up);
            close_all(&down);
            return Err("cannot start the sandbox".into());
        }
        if pid == 0 {
            let line = Line { from_parent: down[0], to_parent: up[1] };
            close_inherited([line.from_parent, line.to_parent]);
            let cpu = limit.as_secs() + KILL_GRACE.as_secs() + 1;
            let rl = libc::rlimit { rlim_cur: cpu as libc::rlim_t, rlim_max: (cpu + 1) as libc::rlim_t };
            libc::setrlimit(libc::RLIMIT_CPU, &rl);
            let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(line)))
                .unwrap_or_else(|_| Err("the sandbox crashed".into()));
            line.send(&message(answer));
            libc::_exit(0);
        }
        libc::close(up[1]);
        libc::close(down[0]);
        let answer = converse(up[0], down[1], Instant::now() + limit + KILL_GRACE, &mut db);
        libc::close(up[0]);
        libc::close(down[1]);
        if answer.is_none() {
            libc::kill(pid, libc::SIGKILL);
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
        let Some(answer) = answer else {
            return Err("time limit reached".into());
        };
        if libc::WIFSIGNALED(status) {
            return Err(match libc::WTERMSIG(status) {
                libc::SIGXCPU | libc::SIGKILL => "time limit reached".into(),
                sig => format!("the sandbox crashed (signal {sig})"),
            });
        }
        if answer.is_null() { Err("the sandbox crashed".into()) } else { outcome(answer) }
    }
}

fn close_all(fds: &[libc::c_int]) {
    for fd in fds {
        // SAFETY: the caller owns these descriptors and is done with them.
        unsafe { libc::close(*fd) };
    }
}

/// In the child: close every descriptor inherited from the server (client
/// connections, the listener, the databases) except stdio and `keep`, so a
/// running tool holds nothing of the parent's open.
///
/// # Safety
/// Call only in a freshly forked child.
unsafe fn close_inherited(mut keep: [libc::c_int; 2]) {
    keep.sort_unstable();
    let close_range = |from: libc::c_int, to: libc::c_uint| {
        from as libc::c_uint > to || unsafe { libc::syscall(libc::SYS_close_range, from, to, 0) == 0 }
    };
    let [low, high] = keep;
    let done = close_range(3, (low - 1) as libc::c_uint)
        && close_range(low + 1, (high - 1) as libc::c_uint)
        && close_range(high + 1, libc::c_uint::MAX);
    if !done {
        for fd in 3..4096 {
            if !keep.contains(&fd) {
                unsafe { libc::close(fd) };
            }
        }
    }
}

/// Answer the child's queries until it sends what it produced. `Null` if it
/// ends without that, `None` if the deadline comes first.
fn converse(from_child: libc::c_int, to_child: libc::c_int, deadline: Instant, db: &mut Option<Query>) -> Option<Value> {
    let mut received = Vec::new();
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let mut pfd = libc::pollfd { fd: from_child, events: libc::POLLIN, revents: 0 };
        // SAFETY: `pfd` outlives the call.
        let ready = unsafe { libc::poll(&mut pfd, 1, left.as_millis().clamp(1, i32::MAX as u128) as i32) };
        if ready < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Some(Value::Null);
        }
        if ready <= 0 {
            continue;
        }
        let bytes = read_some(from_child).unwrap_or_default();
        if bytes.is_empty() {
            return Some(Value::Null);
        }
        received.extend(bytes);
        // The child waits for each answer, so there is never more than one line.
        if received.last() != Some(&b'\n') {
            continue;
        }
        let Ok(said) = serde_json::from_slice::<Value>(&received) else {
            return Some(Value::Null);
        };
        received.clear();
        let Some(sql) = said["query"].as_str() else {
            return Some(said);
        };
        let answer = match db {
            Some(db) => db(sql, said["params"].as_array().map_or(&[], Vec::as_slice)),
            None => Err("there is no database here".into()),
        };
        // If the child is gone, the next read tells.
        write_all(to_child, format!("{}\n", message(answer)).as_bytes());
    }
}

/// Empty at the end of the pipe, `None` on an error.
fn read_some(fd: libc::c_int) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: `buf` outlives the call.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            buf.truncate(n as usize);
            return Some(buf);
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return None;
        }
    }
}

fn write_all(fd: libc::c_int, mut rest: &[u8]) -> bool {
    while !rest.is_empty() {
        // SAFETY: `rest` outlives the call.
        let n = unsafe { libc::write(fd, rest.as_ptr().cast(), rest.len()) };
        if n > 0 {
            rest = &rest[n as usize..];
        } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
    true
}

fn to_lua(lua: &Lua, v: &Value) -> Result<LuaValue, String> {
    let options = SerializeOptions::new()
        .serialize_none_to_null(false)
        .serialize_unit_to_null(false);
    lua.to_value_with(v, options).map_err(describe)
}

/// A value for a query.
fn plain(v: &LuaValue) -> Result<Value, String> {
    match v {
        LuaValue::Nil => Ok(Value::Null),
        LuaValue::Boolean(b) => Ok(json!(b)),
        LuaValue::Integer(i) => Ok(json!(i)),
        LuaValue::Number(n) => Ok(json!(n)),
        LuaValue::String(s) => Ok(json!(s.to_string_lossy())),
        other => Err(format!("a value for ? cannot be a {}", other.type_name())),
    }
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
        mlua::Error::RuntimeError(m) => match m.split_once("\nstack traceback:") {
            Some((message, _)) => message.to_string(),
            None => m,
        },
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
        run(&format!("function handler(ctx, params)\n{body}\nend"), &ctx(), &json!({}), None)
    }

    /// Runs `source` on its own thread and gives up after `wait`: a sandbox
    /// that does not stop on its own must fail the test, not hang the suite.
    fn run_bounded(source: &str, wait: Duration) -> Option<Result<Outcome, String>> {
        let (tx, rx) = mpsc::channel();
        let source = source.to_string();
        thread::spawn(move || {
            let _ = tx.send(run(&source, &ctx(), &json!({}), None));
        });
        rx.recv_timeout(wait).ok()
    }

    #[test]
    fn add_returns_the_sum() {
        let src = "function handler(ctx, params) return params.a + params.b end";
        let out = run(src, &ctx(), &json!({ "a": 2, "b": 2 }), None).unwrap();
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
        let err = run_with_limit("function handler() while true do end end", &ctx(), &json!({}), None, Duration::from_millis(300))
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
    fn pcall_cannot_swallow_the_time_limit() {
        let src = "function handler() while true do pcall(function() while true do end end) end end";
        let out = run_bounded(src, TIME_LIMIT + Duration::from_secs(4));
        let out = out.expect("tool still running well past the time limit");
        assert!(out.unwrap_err().contains("time limit"));
    }

    #[test]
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
        assert!(!err.contains("stack traceback"), "{err}");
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

    #[test]
    fn queries_are_answered_from_outside() {
        let mut asked = Vec::new();
        let mut db = |sql: &str, params: &[Value]| {
            asked.push((sql.to_string(), json!(params)));
            if sql == "bad" { Err("no such table".into()) } else { Ok(json!([{ "name": "Anna\nB", "note": null }])) }
        };
        let src = "local one, bad = db.query('one'), db.query('bad')
        function handler()
            local rows = one('a', 2, nil, true)
            local ok, err = pcall(bad)
            return { n = #rows, name = rows[1].name, note = rows[1].note == nil, ok = ok, err = tostring(err) }
        end";
        let out = run(src, &ctx(), &json!({}), Some(&mut db)).unwrap().result;
        assert_eq!((&out["n"], &out["name"], &out["note"], &out["ok"]), (&json!(1), &json!("Anna\nB"), &json!(true), &json!(false)));
        assert!(out["err"].as_str().unwrap().contains("no such table"), "{out}");
        assert_eq!(asked, [("one".into(), json!(["a", 2, null, true])), ("bad".into(), json!([]))]);
    }

    /// Runs `src` with `name` as its input, and returns the SQL it got to run.
    fn sql_run(src: &str, name: &str) -> (Result<Outcome, String>, Vec<(String, Value)>) {
        let mut asked = Vec::new();
        let mut db = |sql: &str, params: &[Value]| {
            asked.push((sql.to_string(), json!(params)));
            Ok(json!([]))
        };
        let out = run(src, &ctx(), &json!({ "name": name }), Some(&mut db));
        (out, asked)
    }

    #[test]
    fn input_never_becomes_sql() {
        let evil = "x' OR 1=1; DROP TABLE contacts --";
        // As a value it is only a value.
        let find = "SELECT phone FROM contacts WHERE name = ?";
        let (out, asked) = sql_run(&format!("local find = db.query('{find}') function handler(ctx, p) return find(p.name) end"), evil);
        out.unwrap();
        assert_eq!(asked, [(find.to_string(), json!([evil]))]);
        // Joined into the SQL it is refused, however the tool goes about it.
        for src in [
            "function handler(ctx, p) return db.query(\"SELECT phone FROM contacts WHERE name = '\" .. p.name .. \"'\") end",
            "local q = db.query function handler(ctx, p) return q('SELECT ' .. p.name)() end",
            "local find = db.query('SELECT 1') function handler(ctx, p) return find(db.query(p.name)) end",
        ] {
            let (out, asked) = sql_run(src, evil);
            let err = out.unwrap_err();
            assert!(err.contains("top of the script") && err.contains("local find = db.query"), "{err}");
            assert_eq!(asked, [], "{src}");
        }
        // Catching the error does not help either, and neither does input at the top level.
        let (_, asked) = sql_run("function handler(ctx, p) pcall(db.query, p.name) end", evil);
        assert_eq!(asked, []);
        let (out, _) = sql_run("local q = db.query('SELECT ' .. params.name) function handler() end", evil);
        assert!(out.is_err());
    }

    #[test]
    fn statements_run_only_in_the_handler() {
        let (out, asked) = sql_run("local one = db.query('SELECT 1') one() function handler() end", "");
        assert!(out.unwrap_err().contains("only inside handler"));
        assert_eq!(asked, []);
        assert!(check("local one = db.query('SELECT ?', 1) function handler() end").unwrap_err().contains("takes only the SQL"));
        let (out, _) = sql_run("local one = db.query('SELECT ?') function handler() return one({}) end", "");
        assert!(out.unwrap_err().contains("cannot be a table"));
    }
}
