//! What each MCP tool does, and `set_key`, which only the profile page offers:
//! a key must not pass through a chat. Every call gets the caller and its arguments and
//! returns a JSON result or an error message for the caller to read. Each
//! tool's arguments are a struct here; the MCP layer publishes their JSON
//! Schema from the same structs, so what is advertised is what is parsed.

use std::sync::Mutex;
use std::time::Instant;

use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::access::{Caller, Role};
use crate::agent;
use crate::data::{Field, Session};
use crate::lua;
use crate::provider::Provider;
use crate::store::{Conversation, Said, SignedIn, Store, Tool};

const MAX_ACTIVITY: u32 = 200;
const MAX_SOURCE: usize = 64 * 1024;
const MAX_KEY: usize = 4096;
pub const MAX_MESSAGE: usize = 100_000;
const MAX_PEOPLE: usize = 200;
/// The most earlier messages a bot can be set to see.
const MAX_REMEMBERED: u32 = 200;
/// Real API keys are long; a short value is a mistake, and its last 4
/// characters would give most of it away.
const MIN_KEY_CHARS: usize = 20;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateBot {
    /// The bot's name: lowercase letters, digits and _, starting with a letter (at most 40)
    pub name: String,
    /// The bot's instructions (system prompt)
    #[serde(default)]
    pub instructions: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetInstructions {
    pub bot: String,
    pub instructions: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetGreeting {
    pub bot: String,
    pub greeting: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BotRef {
    pub bot: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefineTool {
    pub bot: String,
    /// The tool's name: lowercase letters, digits and _, starting with a letter (at most 40)
    pub name: String,
    /// What the tool does, for whoever calls it
    pub description: String,
    /// JSON Schema of the arguments, with "type": "object"; default: no arguments
    #[serde(default)]
    pub params: Option<Map<String, Value>>,
    /// Lua 5.4 source that defines a global function handler(ctx, params) and returns the
    /// result: a string, a number, a boolean or a table (sent back as JSON). params is a table
    /// of the call's arguments; ctx has bot, tool and caller. Available: the table, string,
    /// math and utf8 libraries and print (its lines come back from test_tool). Not available:
    /// files, the operating system, the network, require or load. Each call has a fresh
    /// state, at most 16 MB of memory and 2 seconds.
    ///
    /// To keep things between calls, use the user's database, if set_database allows it to this
    /// bot: db.query(sql, ...) runs one SQLite statement on the tables made with define_table and
    /// returns a list of records, each a table by column name. Always pass values as ?, as in
    /// db.query("SELECT name, phone FROM contacts WHERE name LIKE ?", "%" .. params.name .. "%").
    /// Joins work; INSERT, UPDATE and DELETE too, with RETURNING to get the records back. A call
    /// that ends in an error changes nothing. A missing value is nil. LIKE and lower() know only
    /// the letters a-z without accents.
    pub source: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolRef {
    pub bot: String,
    pub name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TestTool {
    pub bot: String,
    pub name: String,
    /// The tool's arguments, matching its params schema
    #[serde(default)]
    pub arguments: Option<Map<String, Value>>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModel {
    pub bot: String,
    pub provider: Provider,
    /// The provider's own id for the model, e.g. claude-haiku-5-5 at anthropic
    pub model: String,
    /// Which of your stored keys to use; default: the one named after the provider
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetMemory {
    pub bot: String,
    /// How many earlier messages, its own answers included, the bot sees with each new one: 0 to 200. 0 means it
    /// remembers nothing
    pub messages: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAccess {
    pub bot: String,
    /// Which other signed-in users may use the bot: nobody, only the listed people, or anyone who can sign in here
    #[serde(default)]
    pub signed_in: Option<SignedIn>,
    /// The email addresses people sign in with. Replaces the whole list; counts only while signed_in is listed
    #[serde(default)]
    pub people: Option<Vec<String>>,
    /// Whether visitors who are not signed in may use the bot. Anyone on the internet who knows the bot's id then can
    #[serde(default)]
    pub anonymous: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AskBot {
    /// Your bot's name, or the id (b-...) of a bot that is open to you
    pub bot: String,
    /// What to ask or tell the bot
    pub message: String,
    /// A name you choose for the conversation (letters, digits, - and _, at most 64): the bot then sees its last
    /// messages, as many as set with set_memory. Without one the message stands alone and is not remembered.
    #[serde(default)]
    pub conversation: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDatabase {
    pub bot: String,
    /// Whether the bot's tools may read and change your tables
    pub allowed: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefineTable {
    /// The table's name: lowercase letters, digits and _, starting with a letter (at most 40)
    pub name: String,
    /// All its fields. Besides them every table has id, a number that SQLite gives each new record
    pub fields: Vec<Field>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TableRef {
    pub name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryTables {
    /// One SQLite statement: SELECT (joins work), INSERT, UPDATE or DELETE
    pub sql: String,
    /// The values for each ? in it, in order: text, numbers, true, false or null
    #[serde(default)]
    pub values: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetKey {
    name: String,
    value: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    pub name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Activity {
    /// Only this bot's activity
    #[serde(default)]
    pub bot: Option<String>,
    /// How many (default 20, at most 200)
    #[serde(default)]
    pub limit: Option<u32>,
}

pub fn call(name: &str, args: &Map<String, Value>, caller: &Caller, store: &Mutex<Store>) -> Result<Value, String> {
    let me = caller.email.as_str();
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    match name {
        "list_bots" => {
            let NoArgs {} = parse(args)?;
            let store = lock();
            Ok(json!({ "bots": store.bots(me)?, "shared_with_you": store.shared_with(me)? }))
        }
        "create_bot" => {
            let a: CreateBot = parse(args)?;
            let bot = checked("name", a.name)?;
            logged(store, caller, name, Some(&bot), || {
                lock().create_bot(me, &bot, &a.instructions)?;
                Ok((json!({ "created": bot }), String::new()))
            })
        }
        "set_instructions" => {
            let a: SetInstructions = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                lock().set_instructions(me, &bot, &a.instructions)?;
                Ok((json!({ "updated": bot }), String::new()))
            })
        }
        "set_greeting" => {
            let a: SetGreeting = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                lock().set_greeting(me, &bot, &a.greeting)?;
                Ok((json!({ "updated": bot }), String::new()))
            })
        }
        "delete_bot" => {
            let a: BotRef = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_bot(me, &bot)?;
                Ok((json!({ "deleted": bot }), String::new()))
            })
        }
        "define_tool" => {
            let a: DefineTool = parse(args)?;
            let bot = checked("bot", a.bot)?;
            let tool = checked("name", a.name)?;
            let params = a
                .params
                .map(Value::Object)
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            logged(store, caller, name, Some(&bot), || {
                if a.source.len() > MAX_SOURCE {
                    return Err(format!("source is over {MAX_SOURCE} bytes"));
                }
                check_schema(&params)?;
                lua::check(&a.source)?;
                lock().put_tool(me, &bot, &tool, &a.description, &params, &a.source, &caller.email)?;
                Ok((json!({ "defined": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "list_tools" => {
            let a: BotRef = parse(args)?;
            Ok(json!({ "tools": lock().tools(me, &checked("bot", a.bot)?)? }))
        }
        "get_tool" => {
            let a: ToolRef = parse(args)?;
            Ok(json!({ "tool": lock().tool(me, &checked("bot", a.bot)?, &checked("name", a.name)?)? }))
        }
        "delete_tool" => {
            let a: ToolRef = parse(args)?;
            let bot = checked("bot", a.bot)?;
            let tool = checked("name", a.name)?;
            logged(store, caller, name, Some(&bot), || {
                lock().delete_tool(me, &bot, &tool)?;
                Ok((json!({ "deleted": tool, "bot": bot }), format!("tool {tool}")))
            })
        }
        "test_tool" => {
            let a: TestTool = parse(args)?;
            let bot = checked("bot", a.bot)?;
            let tool = checked("name", a.name)?;
            let arguments = Value::Object(a.arguments.unwrap_or_default());
            logged(store, caller, name, Some(&bot), || {
                let stored = lock().tool(me, &bot, &tool)?;
                // The lock is not held while the tool runs.
                let outcome = run_tool(store, me, &stored, &arguments, caller)?;
                let detail = format!("tool {tool}({arguments}) → {}", outcome.result);
                Ok((serde_json::to_value(outcome).map_err(|e| e.to_string())?, detail))
            })
        }
        "set_model" => {
            let a: SetModel = parse(args)?;
            let bot = checked("bot", a.bot)?;
            let provider = a.provider.name();
            let key = checked("key", a.key.unwrap_or_else(|| provider.into()))?;
            logged(store, caller, name, Some(&bot), || {
                if !valid_model(&a.model) {
                    return Err(format!("{:?} is not a model id", a.model));
                }
                lock().set_model(me, &bot, provider, &a.model, &key)?;
                let detail = format!("{provider} {} with key {key}", a.model);
                Ok((json!({ "updated": bot, "provider": provider, "model": a.model, "key": key }), detail))
            })
        }
        "set_memory" => {
            let a: SetMemory = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                if a.messages > MAX_REMEMBERED {
                    return Err(format!("a bot can see at most {MAX_REMEMBERED} earlier messages"));
                }
                lock().set_memory(me, &bot, a.messages)?;
                Ok((json!({ "updated": bot, "remembers": a.messages }), format!("{} messages", a.messages)))
            })
        }
        "set_database" => {
            let a: SetDatabase = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                lock().set_database(me, &bot, a.allowed)?;
                let detail = if a.allowed { "allowed" } else { "not allowed" };
                Ok((json!({ "updated": bot, "database": a.allowed }), detail.into()))
            })
        }
        "define_table" => {
            let a: DefineTable = parse(args)?;
            let table = checked("name", a.name)?;
            logged(store, caller, name, None, || {
                if let Some(field) = a.fields.iter().find(|f| !valid_name(&f.name)) {
                    checked("field", field.name.clone())?;
                }
                let database = lock().database(me);
                Ok((json!({ "table": database.define(&table, &a.fields)? }), format!("table {table}")))
            })
        }
        "list_tables" => {
            let NoArgs {} = parse(args)?;
            let database = lock().database(me);
            Ok(json!({ "tables": database.tables()? }))
        }
        "delete_table" => {
            let a: TableRef = parse(args)?;
            let table = checked("name", a.name)?;
            logged(store, caller, name, None, || {
                let database = lock().database(me);
                let records = database.delete(&table)?;
                Ok((json!({ "deleted": table, "records": records }), format!("table {table} with {records} records")))
            })
        }
        "query_tables" => {
            let a: QueryTables = parse(args)?;
            logged(store, caller, name, None, || {
                let session = lock().database(me).session(Instant::now() + lua::TIME_LIMIT)?;
                let records = session.query(&a.sql, &a.values)?;
                session.commit()?;
                Ok((json!({ "records": records }), a.sql.clone()))
            })
        }
        "set_access" => {
            let a: SetAccess = parse(args)?;
            let bot = checked("bot", a.bot)?;
            logged(store, caller, name, Some(&bot), || {
                let people = a.people.map(emails).transpose()?;
                let access = lock().set_access(me, &bot, a.signed_in, people.as_deref(), a.anonymous)?;
                let detail = serde_json::to_string(&access).map_err(|e| e.to_string())?;
                Ok((json!({ "updated": bot, "access": access }), detail))
            })
        }
        "ask_bot" => {
            let a: AskBot = parse(args)?;
            if a.message.trim().is_empty() || a.message.len() > MAX_MESSAGE {
                return Err(format!("message must be 1 to {MAX_MESSAGE} bytes"));
            }
            if !a.conversation.as_deref().is_none_or(valid_conversation) {
                return Err("conversation must be 1 to 64 letters, digits, - or _".into());
            }
            // An id has a hyphen and a name cannot, so the two never mix.
            let (owner, bot) = if a.bot.starts_with("b-") {
                lock().bot_open_to(me, &a.bot)?
            } else {
                (me.to_string(), checked("bot", a.bot)?)
            };
            if owner == me && caller.role < Role::Admin {
                return Err("forbidden: your role may only ask bots that others share with you".into());
            }
            // It is the owner's bot, key and activity log, whoever asks.
            let talk = a.conversation.as_deref().map(|name| Conversation { owner: &owner, bot: &bot, talker: me, name });
            let outcome =
                logged_for(store, &owner, caller, name, Some(&bot), || ask(store, &owner, &bot, talk, &a.message, caller, Provider::call));
            if owner == me { outcome } else { for_guest(outcome) }
        }
        "set_key" => {
            let a: SetKey = parse(args)?;
            let key = checked("name", a.name)?;
            logged(store, caller, name, None, || {
                if a.value.trim().chars().count() < MIN_KEY_CHARS || a.value.len() > MAX_KEY {
                    return Err(format!("a key must be at least {MIN_KEY_CHARS} characters and at most {MAX_KEY} bytes"));
                }
                let last4 = lock().put_key(me, &key, &a.value)?;
                Ok((json!({ "set": key, "last4": last4 }), format!("key {key}")))
            })
        }
        "list_keys" => {
            let NoArgs {} = parse(args)?;
            Ok(json!({ "keys": lock().keys(me)? }))
        }
        "delete_key" => {
            let a: KeyRef = parse(args)?;
            let key = checked("name", a.name)?;
            logged(store, caller, name, None, || {
                lock().delete_key(me, &key)?;
                Ok((json!({ "deleted": key }), format!("key {key}")))
            })
        }
        "activity" => {
            let a: Activity = parse(args)?;
            let bot = a.bot.map(|b| checked("bot", b)).transpose()?;
            let limit = a.limit.unwrap_or(20).clamp(1, MAX_ACTIVITY);
            Ok(json!({ "activity": lock().activity(me, bot.as_deref(), limit)? }))
        }
        _ => Err(format!("unknown tool {name}")),
    }
}

/// The name under which visitors who are not signed in appear in the activity
/// log and to the bot's tools. It is no email address, so it is nobody's.
const VISITOR: &str = "visitor";

/// A public bot, as a visitor of a site meets it.
pub struct PublicBot {
    owner: String,
    pub name: String,
}

/// The bot with this id, if its owner lets anonymous visitors in.
pub fn public_bot(store: &Mutex<Store>, id: &str) -> Option<PublicBot> {
    let found = store.lock().unwrap_or_else(|e| e.into_inner()).bot_open_to_visitors(id);
    found.ok().flatten().map(|(owner, name)| PublicBot { owner, name })
}

impl PublicBot {
    pub fn talk<'a>(&'a self, session: &'a str) -> Conversation<'a> {
        Conversation { owner: &self.owner, bot: &self.name, talker: VISITOR, name: session }
    }

    /// What the bot says first, if this session is new and there is a greeting.
    pub fn greeting(&self, store: &Mutex<Store>, session: &str) -> Option<String> {
        greeting(store, self.talk(session))
    }

    /// Answer a visitor. Why it failed is only in the owner's activity log.
    pub fn answer(&self, store: &Mutex<Store>, session: &str, message: &str) -> Option<String> {
        answer_guest(store, self.talk(session), VISITOR, "", "chat", message)
    }
}

/// What the bot says first, if nothing has been said in this conversation and
/// there is a greeting.
pub fn greeting(store: &Mutex<Store>, talk: Conversation) -> Option<String> {
    let store = store.lock().unwrap_or_else(|e| e.into_inner());
    let new = store.said(talk, 1).is_ok_and(|said| said.is_empty());
    let greeting = store.bot(talk.owner, talk.bot).ok()?.greeting;
    (new && !greeting.trim().is_empty()).then_some(greeting)
}

/// Answer someone who is not signed in here, whom the log and the bot's tools
/// call `guest`; `about` tells the bot what is known of them, and `op` is the
/// way they came. `None` if there is no answer: the reason is only in the
/// owner's activity log.
pub fn answer_guest(
    store: &Mutex<Store>,
    talk: Conversation,
    guest: &str,
    about: &str,
    op: &str,
    message: &str,
) -> Option<String> {
    let caller = Caller { email: guest.into(), role: Role::Reader };
    let outcome = logged_for(store, talk.owner, &caller, op, Some(talk.bot), || {
        ask_knowing(store, talk.owner, talk.bot, Some(talk), about, message, &caller, Provider::call)
    });
    outcome.ok()?["answer"].as_str().filter(|a| !a.trim().is_empty()).map(str::to_string)
}

/// Let a bot answer, in the conversation `talk` if there is one. Its
/// instructions, tools and key are its owner's; its tools learn who is asking.
/// `send` makes one model call.
fn ask(
    store: &Mutex<Store>,
    owner: &str,
    bot: &str,
    talk: Option<Conversation>,
    message: &str,
    caller: &Caller,
    send: impl Fn(Provider, &str, &Value) -> Result<Value, String>,
) -> Result<(Value, String), String> {
    ask_knowing(store, owner, bot, talk, "", message, caller, send)
}

/// The same, with `about`: what the bot is told of who is asking, after its
/// instructions.
#[allow(clippy::too_many_arguments)]
fn ask_knowing(
    store: &Mutex<Store>,
    owner: &str,
    bot: &str,
    talk: Option<Conversation>,
    about: &str,
    message: &str,
    caller: &Caller,
    send: impl Fn(Provider, &str, &Value) -> Result<Value, String>,
) -> Result<(Value, String), String> {
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    // Everything is read first; the lock is not held while the bot thinks.
    let (stored, provider, tools, key, mut said) = {
        let store = lock();
        let stored = store.bot(owner, bot)?;
        let provider = Provider::from_name(&stored.provider)
            .ok_or_else(|| format!("bot {bot} has no model yet: choose one with set_model"))?;
        let tools = store.tools(owner, bot)?;
        let key = store
            .key(owner, &stored.key)
            .map_err(|e| format!("{e}: add your {} API key as {} on botforge's profile page, in a browser", provider.name(), stored.key))?;
        let mut said = talk.map_or(Ok(Vec::new()), |t| store.said(t, stored.remembers))?;
        // An odd number cuts a pair in half, and providers want the person first.
        if said.first().is_some_and(|s| s.by_bot) {
            said.remove(0);
        }
        (stored, provider, tools, key, said)
    };
    said.push(Said { by_bot: false, text: message.into() });
    let instructions = format!("{}\n\n{about}", stored.instructions);
    let answer = agent::answer(
        provider,
        &stored.model,
        instructions.trim_end(),
        &tools,
        &said,
        |body| send(provider, &key, body),
        |tool, arguments| {
            let stored = lock().tool(owner, bot, tool)?;
            run_tool(store, owner, &stored, arguments, caller).map(|o| o.result)
        },
    )?;
    // Providers refuse an empty message, so an empty answer is not kept.
    if let Some(talk) = talk.filter(|_| !answer.answer.trim().is_empty()) {
        lock().remember(talk, message, &answer.answer)?;
    }
    let used: Vec<&str> = answer.tool_calls.iter().map(|c| c.tool.as_str()).collect();
    let detail = format!("{message:?} → {:?} (tools: {})", answer.answer, used.join(", "));
    Ok((serde_json::to_value(answer).map_err(|e| e.to_string())?, detail))
}

/// What someone who does not own the bot gets back: the answer alone. Its
/// tools, model and errors are the owner's business.
fn for_guest(outcome: Result<Value, String>) -> Result<Value, String> {
    match outcome {
        Ok(v) => Ok(json!({ "answer": v["answer"] })),
        Err(_) => Err("the bot could not answer; its owner can see why in their activity log".into()),
    }
}

/// Addresses as the sign-in layer writes them.
fn emails(people: Vec<String>) -> Result<Vec<String>, String> {
    if people.len() > MAX_PEOPLE {
        return Err(format!("at most {MAX_PEOPLE} people"));
    }
    people
        .into_iter()
        .map(|p| {
            let email = p.trim().to_lowercase();
            let valid = email.len() <= 254
                && !email.contains(|c: char| c.is_whitespace() || c.is_control())
                && email.split_once('@').is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'));
            if valid { Ok(email) } else { Err(format!("{p:?} is not an email address")) }
        })
        .collect()
}

/// Run a stored tool of `owner` in the sandbox, after checking the arguments.
/// If its bot may use the owner's database, everything the tool changes there
/// is kept together when it succeeds, and nothing when it fails. The store is
/// not locked while the tool runs.
fn run_tool(store: &Mutex<Store>, owner: &str, tool: &Tool, arguments: &Value, caller: &Caller) -> Result<lua::Outcome, String> {
    check_arguments(&tool.params, arguments)?;
    let ctx = json!({ "bot": tool.bot, "tool": tool.name, "caller": caller.email });
    let source = tool.source.as_deref().unwrap_or_default();
    let failed = |e| format!("tool {} failed: {e}", tool.name);
    let (allowed, database) = {
        let store = store.lock().unwrap_or_else(|e| e.into_inner());
        (store.bot(owner, &tool.bot)?.database, store.database(owner))
    };
    let deadline = Instant::now() + lua::TIME_LIMIT;
    let mut session = None;
    let mut query = |sql: &str, values: &[Value]| {
        if session.is_none() {
            session = Some(database.session(deadline)?);
        }
        session.as_ref().map_or(Ok(Value::Null), |s| s.query(sql, values))
    };
    let outcome = lua::run(source, &ctx, arguments, if allowed { Some(&mut query) } else { None }).map_err(failed)?;
    session.map_or(Ok(()), Session::commit).map_err(failed)?;
    Ok(outcome)
}

/// Shaped like a model id of any provider, e.g. `claude-haiku-5-5` or
/// `mistralai/some-model:free`.
fn valid_model(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '/' | ':' | '@'))
}

pub fn valid_conversation(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Run a change and write it to the activity log, whether it worked or not.
pub fn logged(
    store: &Mutex<Store>,
    caller: &Caller,
    op: &str,
    bot: Option<&str>,
    f: impl FnOnce() -> Result<(Value, String), String>,
) -> Result<Value, String> {
    logged_for(store, &caller.email, caller, op, bot, f)
}

/// The same, in the log of `owner`, whose bot `caller` is using.
fn logged_for(
    store: &Mutex<Store>,
    owner: &str,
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
        .record(owner, &caller.email, op, bot, ok, &detail);
    outcome.map(|(v, _)| v)
}

pub fn parse<T: DeserializeOwned>(args: &Map<String, Value>) -> Result<T, String> {
    serde_json::from_value(Value::Object(args.clone())).map_err(|e| format!("invalid arguments: {e}"))
}

pub fn checked(field: &str, name: String) -> Result<String, String> {
    if valid_name(&name) {
        Ok(name)
    } else {
        Err(format!(
            "{field} {name:?} is not a valid name: lowercase letters, digits and _, starting with a letter, at most 40"
        ))
    }
}

/// Bot and tool names become function names for the model later, so they are
/// kept to what every provider accepts.
pub fn valid_name(s: &str) -> bool {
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
    use std::time::Duration;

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
        assert!(go(&s, "create_bot", json!({ "name": 5 })).unwrap_err().starts_with("invalid arguments:"));
        assert!(go(&s, "create_bot", json!({})).unwrap_err().contains("missing field `name`"));
        assert!(go(&s, "create_bot", json!({ "name": "x", "extra": 1 })).unwrap_err().contains("unknown field"));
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
        assert!(err.starts_with("invalid arguments:"), "{err}");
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

    #[test]
    fn ask_bot_needs_a_model_your_own_key_and_your_own_bot() {
        let vault = crate::keys::Vault::from_hex(&"ab".repeat(32)).unwrap();
        let s = Mutex::new(Store::open(":memory:").unwrap().with_vault(Some(vault)));
        go(&s, "create_bot", json!({ "name": "calculator" })).unwrap();
        // No call gets as far as the network: nobody here has a key.
        let ask = json!({ "bot": "calculator", "message": "2 + 2?" });
        let err = go(&s, "ask_bot", ask.clone()).unwrap_err();
        assert!(err.contains("no model yet") && err.contains("set_model"), "{err}");

        go(&s, "set_model", json!({ "bot": "calculator", "provider": "openai", "model": "test-model" })).unwrap();
        let err = go(&s, "ask_bot", ask.clone()).unwrap_err();
        assert!(err.contains("as openai on botforge's profile page"), "{err}");

        let other = Caller { email: "other@example.org".into(), role: Role::Admin };
        let err = call("ask_bot", ask.as_object().unwrap(), &other, &s).unwrap_err();
        assert_eq!(err, "no bot named calculator");
    }

    fn user(email: &str, role: Role) -> Caller {
        Caller { email: email.into(), role }
    }

    fn as_user(s: &Mutex<Store>, who: &Caller, name: &str, args: Value) -> Result<Value, String> {
        call(name, args.as_object().unwrap(), who, s)
    }

    fn id_of(s: &Mutex<Store>, bot: &str) -> String {
        let bots = go(s, "list_bots", json!({})).unwrap();
        let found = bots["bots"].as_array().unwrap().iter().find(|b| b["name"] == json!(bot)).unwrap();
        found["id"].as_str().unwrap().to_string()
    }

    /// Whether `who` gets in. The bot has no model, so whoever does is told
    /// that it could not answer; nobody reaches the network.
    fn let_in(s: &Mutex<Store>, who: &Caller, id: &str) -> bool {
        let err = as_user(s, who, "ask_bot", json!({ "bot": id, "message": "hi" })).unwrap_err();
        assert!(err.contains("could not answer") || err == format!("no bot with id {id} is open to you"), "{err}");
        err.contains("could not answer")
    }

    #[test]
    fn a_bot_is_open_only_to_those_its_owner_lets_in() {
        let s = calculator();
        let id = id_of(&s, "calculator");
        let (anna, ben) = (user("anna@example.org", Role::Reader), user("ben@example.org", Role::Admin));
        let who = || (let_in(&s, &anna, &id), let_in(&s, &ben, &id));
        let set = |args: Value| {
            let mut full = json!({ "bot": "calculator" });
            full.as_object_mut().unwrap().extend(args.as_object().unwrap().clone());
            go(&s, "set_access", full)
        };
        assert_eq!(who(), (false, false));
        // A list alone opens nothing, and neither does letting visitors in.
        set(json!({ "people": [" Anna@Example.org "], "anonymous": true })).unwrap();
        assert_eq!(who(), (false, false));
        let r = set(json!({ "signed_in": "listed" })).unwrap();
        assert_eq!(r["access"], json!({ "signed_in": "listed", "people": ["anna@example.org"], "anonymous": true }));
        assert_eq!(who(), (true, false));
        set(json!({ "signed_in": "anyone" })).unwrap();
        assert_eq!(who(), (true, true));
        set(json!({ "signed_in": "listed", "people": ["ben@example.org"] })).unwrap();
        assert_eq!(who(), (false, true));
        // A refused change changes nothing.
        assert!(set(json!({ "signed_in": "anyone", "people": ["not an address"] })).is_err());
        assert_eq!(who(), (false, true));
        set(json!({ "signed_in": "nobody" })).unwrap();
        assert_eq!(who(), (false, false));
    }

    #[test]
    fn sharing_lets_people_ask_and_nothing_else() {
        let s = calculator();
        let id = id_of(&s, "calculator");
        let anna = user("anna@example.org", Role::Admin);
        go(&s, "set_access", json!({ "bot": "calculator", "signed_in": "listed", "people": ["anna@example.org"] })).unwrap();
        let seen = as_user(&s, &anna, "list_bots", json!({})).unwrap();
        assert_eq!(seen["shared_with_you"], json!([{ "id": id, "name": "calculator", "owner": "admin@example.org" }]));
        assert_eq!(seen["bots"], json!([]));
        for bot in ["calculator", id.as_str()] {
            for (tool, args) in [
                ("get_tool", json!({ "bot": bot, "name": "add" })),
                ("list_tools", json!({ "bot": bot })),
                ("test_tool", json!({ "bot": bot, "name": "add", "arguments": { "a": 1, "b": 1 } })),
                ("set_instructions", json!({ "bot": bot, "instructions": "mine" })),
                ("set_access", json!({ "bot": bot, "signed_in": "anyone" })),
                ("delete_bot", json!({ "bot": bot })),
            ] {
                // Her own space has no such bot, so at most she sees an empty list.
                let r = as_user(&s, &anna, tool, args);
                assert!(r.is_err() || r.as_ref().unwrap() == &json!({ "tools": [] }), "{tool}: {r:?}");
            }
        }
        // The owner sees who asked what, and why it failed; the asker does not.
        assert!(let_in(&s, &anna, &id));
        let log = go(&s, "activity", json!({ "bot": "calculator", "limit": 1 })).unwrap()["activity"][0].clone();
        assert_eq!((&log["caller"], &log["ok"]), (&json!("anna@example.org"), &json!(false)));
        assert!(log["detail"].as_str().unwrap().contains("no model yet"), "{log}");
        let hers = as_user(&s, &anna, "activity", json!({})).unwrap();
        assert!(!hers.to_string().contains("no model yet"), "{hers}");
        let full = json!({ "answer": "4", "model": "m", "tool_calls": [{ "tool": "add" }], "usage": {} });
        assert_eq!(for_guest(Ok(full)).unwrap(), json!({ "answer": "4" }));
    }

    #[test]
    fn a_bot_made_again_under_its_old_name_is_closed_and_has_a_new_id() {
        let s = calculator();
        let old = id_of(&s, "calculator");
        go(&s, "set_access", json!({ "bot": "calculator", "signed_in": "listed", "people": ["anna@example.org"] })).unwrap();
        go(&s, "delete_bot", json!({ "bot": "calculator" })).unwrap();
        go(&s, "create_bot", json!({ "name": "calculator" })).unwrap();
        let bots = go(&s, "list_bots", json!({})).unwrap();
        assert_eq!(bots["bots"][0]["access"], json!({ "signed_in": "nobody", "people": [], "anonymous": false }));
        assert_ne!(id_of(&s, "calculator"), old);
        assert!(!let_in(&s, &user("anna@example.org", Role::Admin), &old));
    }

    #[test]
    fn what_is_known_of_the_person_follows_the_instructions() {
        let s = Mutex::new(Store::open(":memory:").unwrap().with_vault(crate::keys::Vault::from_hex(&"11".repeat(32)).ok()));
        go(&s, "create_bot", json!({ "name": "helper", "instructions": "Be kind." })).unwrap();
        go(&s, "set_key", json!({ "name": "anthropic", "value": "sk-test-0123456789-0123456789" })).unwrap();
        go(&s, "set_model", json!({ "bot": "helper", "provider": "anthropic", "model": "m" })).unwrap();
        for (about, system) in [("", "Be kind."), ("It is Anna.", "Be kind.\n\nIt is Anna.")] {
            let send = |_: Provider, _: &str, body: &Value| {
                assert_eq!(body["system"], json!(system));
                Ok(json!({ "stop_reason": "end_turn", "content": [{ "type": "text", "text": "ok" }] }))
            };
            ask_knowing(&s, "admin@example.org", "helper", None, about, "hi", &admin(), send).unwrap();
        }
    }

    #[test]
    fn a_bot_sees_as_much_of_the_conversation_as_its_owner_set() {
        let s = Mutex::new(Store::open(":memory:").unwrap().with_vault(crate::keys::Vault::from_hex(&"11".repeat(32)).ok()));
        go(&s, "create_bot", json!({ "name": "helper" })).unwrap();
        go(&s, "set_key", json!({ "name": "anthropic", "value": "sk-test-0123456789-0123456789" })).unwrap();
        go(&s, "set_model", json!({ "bot": "helper", "provider": "anthropic", "model": "m" })).unwrap();
        let me = user("admin@example.org", Role::Admin);
        // The messages the model gets with `message`; it answers "re: <message>".
        let seen = |message: &str| {
            let sent = std::cell::RefCell::new(Vec::new());
            let send = |_: Provider, _: &str, body: &Value| {
                for m in body["messages"].as_array().unwrap() {
                    sent.borrow_mut().push(m["content"].as_str().unwrap().to_string());
                }
                Ok(json!({ "stop_reason": "end_turn", "content": [{ "type": "text", "text": format!("re: {message}") }] }))
            };
            let talk = Conversation { owner: &me.email, bot: "helper", talker: &me.email, name: "t" };
            ask(&s, &me.email, "helper", Some(talk), message, &me, send).unwrap();
            sent.into_inner()
        };
        let set = |n: u32| go(&s, "set_memory", json!({ "bot": "helper", "messages": n }));
        assert_eq!(seen("a"), ["a"]);
        assert_eq!(seen("b"), ["a", "re: a", "b"]);
        set(2).unwrap();
        assert_eq!(seen("c"), ["b", "re: b", "c"]);
        // Half a pair is left out.
        set(3).unwrap();
        assert_eq!(seen("d"), ["c", "re: c", "d"]);
        set(0).unwrap();
        assert_eq!(seen("e"), ["e"]);
        set(200).unwrap();
        assert_eq!(seen("f").len(), 11);
        assert!(set(201).is_err());
    }

    /// `calculator` with a tool that adds a contact and then fails if told to.
    fn with_contacts(allowed: bool) -> Mutex<Store> {
        let s = calculator();
        go(&s, "define_table", json!({ "name": "contacts", "fields": [
            { "name": "name", "type": "text", "required": true }, { "name": "phone", "type": "text" }
        ] }))
        .unwrap();
        define(&s, json!({ "name": "save", "source": "function handler(ctx, p)
            db.query('INSERT INTO contacts (name, phone) VALUES (?, ?)', p.name, p.phone)
            if p.fail then error('boom') end
            return db.query('SELECT count(*) AS n FROM contacts')[1].n
        end" }))
        .unwrap();
        if allowed {
            go(&s, "set_database", json!({ "bot": "calculator", "allowed": true })).unwrap();
        }
        s
    }

    fn save(s: &Mutex<Store>, arguments: Value) -> Result<Value, String> {
        go(s, "test_tool", json!({ "bot": "calculator", "name": "save", "arguments": arguments })).map(|v| v["result"].clone())
    }

    #[test]
    fn tools_and_the_owner_work_with_the_same_records() {
        let s = with_contacts(true);
        assert_eq!(save(&s, json!({ "name": "Anna", "phone": "+1" })), Ok(json!(1)));
        assert!(save(&s, json!({ "name": "Ben", "fail": true })).is_err());
        assert!(save(&s, json!({ "phone": "+3" })).unwrap_err().contains("contacts.name"));
        let query = |sql: &str| go(&s, "query_tables", json!({ "sql": sql, "values": ["Anna"] })).unwrap()["records"].clone();
        assert_eq!(query("SELECT id, name, phone FROM contacts WHERE name >= ?"), json!([{ "id": 1, "name": "Anna", "phone": "+1" }]));
        // The tables are the user's, not the bot's.
        go(&s, "delete_bot", json!({ "bot": "calculator" })).unwrap();
        assert_eq!(query("DELETE FROM contacts WHERE name = ? RETURNING phone"), json!([{ "phone": "+1" }]));
    }

    #[test]
    fn only_bots_that_are_allowed_reach_the_database() {
        let s = with_contacts(false);
        assert!(save(&s, json!({ "name": "Anna" })).unwrap_err().contains("set_database"));
        go(&s, "set_database", json!({ "bot": "calculator", "allowed": true })).unwrap();
        assert!(save(&s, json!({ "name": "Anna" })).is_ok());
        go(&s, "set_database", json!({ "bot": "calculator", "allowed": false })).unwrap();
        assert!(save(&s, json!({ "name": "Ben" })).is_err());
    }

    #[test]
    fn users_never_reach_each_others_tables() {
        let s = with_contacts(true);
        save(&s, json!({ "name": "Anna" })).unwrap();
        let other = user("other@example.org", Role::Admin);
        let args = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(call("list_tables", &args(json!({})), &other, &s).unwrap(), json!({ "tables": [] }));
        let sql = args(json!({ "sql": "SELECT name FROM contacts" }));
        assert!(call("query_tables", &sql, &other, &s).unwrap_err().contains("no such table"));
    }

    #[test]
    fn tools_that_run_at_the_same_time_lose_nothing() {
        let s = Arc::new(with_contacts(true));
        let calls: Vec<_> = (0..8)
            .map(|i| {
                let s = s.clone();
                thread::spawn(move || save(&s, json!({ "name": format!("p{i}") })).unwrap())
            })
            .collect();
        calls.into_iter().for_each(|c| drop(c.join().unwrap()));
        assert_eq!(save(&s, json!({ "name": "last" })), Ok(json!(9)));
    }
}
