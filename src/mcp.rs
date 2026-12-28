//! The MCP server, on rmcp (Streamable HTTP, stateless, JSON responses). The
//! signed-in caller comes from the sign-in layer in front (`access`); a caller
//! sees and may call only the tools their role allows. Tool calls run on the
//! blocking pool: the store is SQLite and tools run in a forked sandbox.

use std::sync::{Arc, Mutex};

use rmcp::handler::server::common::schema_for_type;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation, InitializeResult,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};

use crate::access::{Caller, Role};
use crate::ops;
use crate::store::Store;
use crate::whatsapp::{self, Meta};

const INSTRUCTIONS: &str = "botforge keeps bots on a home server, each user in their own space. A \
bot is a name, instructions and tools; each tool is a Lua script that runs in a sandbox. Start \
with list_bots. To give a bot a tool, write it with define_tool, then try it with test_tool \
before relying on it. To let tools keep things, describe tables with define_table and allow the \
bot to use them with set_database: the user has one database, which all their allowed bots \
share and which you can query with query_tables. ask_bot lets the bot itself answer: its model reads the message and \
uses its tools. That needs a model chosen with set_model and the user's API key \
for that provider. The user adds keys on botforge's profile page, in a browser at this \
server's address without /mcp. Never ask for a key in the chat. A bot is its owner's alone until \
set_access opens it to others. To let a bot answer on WhatsApp, connect the number once with \
connect_whatsapp, then choose its bot with set_whatsapp.";

struct ToolDef {
    name: &'static str,
    description: &'static str,
    role: Role,
    schema: fn() -> Arc<JsonObject>,
    read_only: bool,
    destructive: bool,
}

const fn def(
    name: &'static str,
    description: &'static str,
    role: Role,
    schema: fn() -> Arc<JsonObject>,
    read_only: bool,
    destructive: bool,
) -> ToolDef {
    ToolDef { name, description, role, schema, read_only, destructive }
}

const TOOLS: &[ToolDef] = &[
    def("list_bots", "Your bots, with their instructions, tool names and who may use them, and the bots others share with you by listing you.",
        Role::Reader, schema_for_type::<ops::NoArgs>, true, false),
    def("create_bot", "Create a bot. Its instructions are what it is for and how it behaves.",
        Role::Admin, schema_for_type::<ops::CreateBot>, false, false),
    def("set_instructions", "Replace a bot's instructions.",
        Role::Admin, schema_for_type::<ops::SetInstructions>, false, false),
    def("set_greeting", "Set what a bot says first to someone new: when a visitor of a site opens a chat, and on WhatsApp before its first answer to a person, as a message of its own. It is sent word for word, so it suits a privacy note. An empty greeting means the bot says nothing first.",
        Role::Admin, schema_for_type::<ops::SetGreeting>, false, false),
    def("delete_bot", "Delete a bot and all its tools. Cannot be undone.",
        Role::Admin, schema_for_type::<ops::BotRef>, false, true),
    def("define_tool", "Give a bot a tool, or replace the tool of the same name. The source is checked before it is stored.",
        Role::Admin, schema_for_type::<ops::DefineTool>, false, false),
    def("list_tools", "A bot's tools: name, description and argument schema.",
        Role::Reader, schema_for_type::<ops::BotRef>, true, false),
    def("get_tool", "One tool, including its Lua source.",
        Role::Reader, schema_for_type::<ops::ToolRef>, true, false),
    def("delete_tool", "Remove a tool from a bot. Cannot be undone.",
        Role::Admin, schema_for_type::<ops::ToolRef>, false, true),
    def("test_tool", "Run one of a bot's tools in the sandbox with the given arguments, and return its result, printed lines and time taken. What it changes in the database is really changed.",
        Role::Admin, schema_for_type::<ops::TestTool>, false, false),
    def("set_model", "Choose what a bot thinks with: a provider, one of its models, and which of your stored keys to use.",
        Role::Admin, schema_for_type::<ops::SetModel>, false, false),
    def("set_memory", "Set how many earlier messages of a conversation a bot sees with each new one (10 unless changed). More lets it follow longer talks, and makes every answer cost more.",
        Role::Admin, schema_for_type::<ops::SetMemory>, false, false),
    def("set_database", "Choose whether a bot's tools may read and change the user's tables; a new bot may not. The tables have no further protection: whoever may use the bot (see set_access and set_whatsapp) can reach what its tools give out.",
        Role::Admin, schema_for_type::<ops::SetDatabase>, false, false),
    def("define_table", "Make a table in the user's database, for all their bots that are allowed to use it, or add fields to one. To add fields, give the old ones unchanged and the new ones, which cannot be required.",
        Role::Admin, schema_for_type::<ops::DefineTable>, false, false),
    def("list_tables", "The tables of your database, with their fields and how many records each has.",
        Role::Reader, schema_for_type::<ops::NoArgs>, true, false),
    def("delete_table", "Delete a table and all its records. Cannot be undone.",
        Role::Admin, schema_for_type::<ops::TableRef>, false, true),
    def("query_tables", "Read or change the records of your tables with one SQL statement. What it changes cannot be undone.",
        Role::Admin, schema_for_type::<ops::QueryTables>, false, true),
    def("set_access", "Choose who may use a bot besides you: other signed-in users, anonymous visitors, or nobody (as every bot starts). Anonymous access puts the bot on the internet: anyone who knows its id can chat with it at the WebSocket address /bot/<id>/ws of this server. What you leave out stays as it is. Others can only ask the bot, by its id: they never get its instructions, tools or settings, though a bot may repeat its instructions when asked, so keep secrets out of them. Their questions are billed to your API key and show in your activity log.",
        Role::Admin, schema_for_type::<ops::SetAccess>, false, false),
    // Readers may ask bots shared with them; ops refuses them their own.
    def("ask_bot", "Ask a bot something: your own, or one that is open to you. Its own model answers, following its instructions and using its tools; for your own bot the result also lists the tools it called and the tokens used. Billed to the API key of the bot's owner, who can read what you ask.",
        Role::Reader, schema_for_type::<ops::AskBot>, false, false),
    def("connect_whatsapp", "Connect a WhatsApp Business number, once; set_whatsapp then chooses the bot that answers there. First the user adds two keys on the profile page: the access token of their Meta app as whatsapp_token and the app's secret as whatsapp_secret. Checks both with Meta. Connecting a number again changes which keys it uses.",
        Role::Admin, schema_for_type::<whatsapp::Connect>, false, false),
    def("set_whatsapp", "Choose the bot that answers on a connected WhatsApp number, and who may write to it. Botforge tells Meta where the bot is. At first only the listed people may write; others get no answer and show in the activity log. What you leave out stays as it is, but a number that was open to anyone closes when its bot changes. The bot learns the writer's phone number and the name they gave themselves, and so does its model provider. It only answers, it never writes first. Its answers use your API key, and Meta may charge for them.",
        Role::Admin, schema_for_type::<whatsapp::Set>, false, false),
    def("list_whatsapp", "Your connected WhatsApp numbers: the bot that answers on each, and who may write to it.",
        Role::Reader, schema_for_type::<ops::NoArgs>, true, false),
    def("disconnect_whatsapp", "Forget a WhatsApp number: no bot answers there any more. The bot, its conversations and your keys stay.",
        Role::Admin, schema_for_type::<whatsapp::NumberRef>, false, true),
    def("list_keys", "Your stored API keys: name, last 4 characters and when it was set. Never the keys themselves. Keys are added and replaced on botforge's profile page, in a browser.",
        Role::Reader, schema_for_type::<ops::NoArgs>, true, false),
    def("delete_key", "Delete one of your stored API keys. Cannot be undone.",
        Role::Admin, schema_for_type::<ops::KeyRef>, false, true),
    def("activity", "What happened in your space, newest first: bots and tools created, changed, deleted and run, and whether it worked.",
        Role::Reader, schema_for_type::<ops::Activity>, true, false),
];

#[derive(Clone)]
pub struct Engine {
    store: Arc<Mutex<Store>>,
    meta: Arc<Meta>,
}

impl Engine {
    pub fn new(store: Arc<Mutex<Store>>, meta: Arc<Meta>) -> Self {
        Self { store, meta }
    }
}

/// The caller the sign-in layer attached to the HTTP request.
fn caller(ctx: &RequestContext<RoleServer>) -> Result<Caller, McpError> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Caller>())
        .cloned()
        .ok_or_else(|| McpError::internal_error("no signed-in caller on the request", None))
}

fn tool(def: &ToolDef) -> Tool {
    let mut tool = Tool::new(def.name, def.description, (def.schema)());
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(def.read_only)
            .destructive(def.destructive)
            // Only a thinking bot (the model) and WhatsApp reach outside this server.
            .open_world(def.name == "ask_bot" || (def.name.ends_with("_whatsapp") && !def.read_only)),
    );
    tool
}

impl ServerHandler for Engine {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("botforge", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let caller = caller(&ctx)?;
        let tools = TOOLS.iter().filter(|t| caller.role >= t.role).map(tool).collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let caller = caller(&ctx)?;
        let name = request.name.to_string();
        let Some(def) = TOOLS.iter().find(|t| t.name == name) else {
            return Err(McpError::invalid_params(format!("unknown tool {name}"), None));
        };
        if caller.role < def.role {
            return Ok(error("forbidden: your role may not do this".into()));
        }
        let args = request.arguments.unwrap_or_default();
        let (store, meta) = (self.store.clone(), self.meta.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            if name.ends_with("_whatsapp") {
                whatsapp::call(&name, &args, &caller, &store, &meta)
            } else {
                ops::call(&name, &args, &caller, &store)
            }
        })
            .await
            .map_err(|e| McpError::internal_error(format!("tool call failed: {e}"), None))?;
        Ok(match outcome {
            Ok(v) => CallToolResponse::Complete(CallToolResult::structured(v)),
            Err(e) => error(e),
        })
    }
}

fn error(message: String) -> CallToolResponse {
    CallToolResponse::Complete(CallToolResult::error(vec![ContentBlock::text(message)]))
}
