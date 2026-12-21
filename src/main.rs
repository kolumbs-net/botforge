//! botforge engine: an MCP server that keeps bots and their Lua tools.

mod access;
mod http;
mod lua;
mod mcp;
mod ops;
mod store;

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

use access::Auth;
use http::{Request, Response};
use store::Store;

struct Ctx {
    store: Mutex<Store>,
    auth: Auth,
}

fn main() {
    let var = |k: &str, default: &str| std::env::var(k).unwrap_or_else(|_| default.to_string());
    let db = var("BOTFORGE_DB", "./botforge-engine.db");
    let addr = var("BOTFORGE_ADDR", "127.0.0.1:9700");

    let store = Store::open(&db).unwrap_or_else(|e| fatal(&format!("cannot open {db}: {e}")));
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| fatal(&format!("cannot listen on {addr}: {e}")));
    let ctx = Arc::new(Ctx { store: Mutex::new(store), auth: Auth::from_env() });
    serve(listener, ctx);
}

fn fatal(message: &str) -> ! {
    eprintln!("botforge: {message}");
    std::process::exit(1);
}

fn serve(listener: TcpListener, ctx: Arc<Ctx>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let ctx = ctx.clone();
        thread::spawn(move || handle_connection(stream, &ctx));
    }
}

fn handle_connection(stream: TcpStream, ctx: &Ctx) {
    if let Ok(req) = http::read_request(&stream) {
        http::write_response(&stream, handle(&req, ctx));
    }
}

fn handle(req: &Request, ctx: &Ctx) -> Response {
    let path = req.path.split('?').next().unwrap_or("");
    if path.starts_with("/.well-known/oauth-protected-resource") {
        return Response::json(200, &ctx.auth.metadata()).header("Access-Control-Allow-Origin", "*");
    }
    if path != "/mcp" {
        return Response::new(404, "text/plain", "not found\n");
    }
    if req.method != "POST" {
        return Response::new(405, "text/plain", "POST only\n").header("Allow", "POST");
    }
    let caller = match ctx.auth.caller(req.header("authorization")) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Response::json(401, &json!({ "error": "sign-in required" }))
                .header("WWW-Authenticate", &ctx.auth.www_authenticate(None));
        }
        Err(e) => {
            return Response::json(401, &json!({ "error": e }))
                .header("WWW-Authenticate", &ctx.auth.www_authenticate(Some("invalid_token")));
        }
    };
    let Ok(msg) = serde_json::from_slice::<Value>(&req.body) else {
        return Response::json(400, &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}));
    };
    if !msg.is_object() {
        return Response::json(400, &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "one JSON-RPC message per request"}}));
    }
    match mcp::handle(&msg, &caller, |name, args| ops::call(name, args, &caller, &ctx.store)) {
        Some(resp) => Response::json(200, &resp),
        None => Response::empty(202),
    }
}
