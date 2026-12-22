//! botforge engine: an MCP server that keeps bots and their Lua tools.

mod access;
mod http;
mod keys;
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

    let vault = keys::Vault::from_env().unwrap_or_else(|e| fatal(&e));
    let rotating = vault.as_ref().is_some_and(keys::Vault::has_previous);
    let store = Store::open(&db)
        .unwrap_or_else(|e| fatal(&format!("cannot open {db}: {e}")))
        .with_vault(vault);
    if rotating {
        let (rotated, unreadable) = store.rotate().unwrap_or_else(|e| fatal(&format!("key rotation failed: {e}")));
        eprintln!("botforge: master key rotation: {rotated} keys sealed again, {unreadable} open with neither key");
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::{Read, Write};

    pub const ISSUER: &str = "https://auth.test";
    pub const BASE: &str = "https://bots.test/botforge";
    const KID: &str = "test-key";

    /// A signing key the test trusts, standing in for the sign-in server.
    pub struct Signer {
        key: Ed25519KeyPair,
    }

    impl Signer {
        pub fn new() -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            Self { key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap() }
        }

        pub fn jwks(&self) -> String {
            let x = URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref());
            json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": KID, "x": x }] }).to_string()
        }

        pub fn token_for(&self, aud: &str, role: &str) -> String {
            self.token_full(aud, &format!("{role}@example.org"), role)
        }

        /// A token for user `email` with `role`, for this server.
        pub fn token_as(&self, email: &str, role: &str) -> String {
            self.token_full(&format!("{BASE}/mcp"), email, role)
        }

        fn token_full(&self, aud: &str, email: &str, role: &str) -> String {
            let now = chrono::Utc::now().timestamp();
            let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
            let head = enc(json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": KID }));
            let claims = enc(json!({
                "iss": ISSUER, "sub": "u1", "aud": aud, "exp": now + 600, "iat": now,
                "email": email, "role": role, "client_id": "test-client"
            }));
            let signing = format!("{head}.{claims}");
            let sig = URL_SAFE_NO_PAD.encode(self.key.sign(signing.as_bytes()).as_ref());
            format!("{signing}.{sig}")
        }

        pub fn token(&self, role: &str) -> String {
            self.token_for(&format!("{BASE}/mcp"), role)
        }

        pub fn auth(&self) -> Auth {
            let jwks = self.jwks();
            Auth::new(BASE, Some(ISSUER.into()), |i, a| auth::check::Verifier::with_jwks(i, a, &jwks).unwrap())
        }
    }

    struct Server {
        addr: std::net::SocketAddr,
        signer: Signer,
    }

    struct Reply {
        status: u16,
        head: String,
        body: Value,
        raw: String,
    }

    impl Server {
        fn start() -> Self {
            Self::start_with(Some(crate::keys::Vault::from_hex(&"11".repeat(32)).unwrap()))
        }

        fn start_with(vault: Option<crate::keys::Vault>) -> Self {
            let signer = Signer::new();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let store = Store::open(":memory:").unwrap().with_vault(vault);
            let ctx = Arc::new(Ctx { store: Mutex::new(store), auth: signer.auth() });
            thread::spawn(move || serve(listener, ctx));
            Self { addr, signer }
        }

        fn send(&self, method: &str, path: &str, auth: Option<&str>, body: &str) -> Reply {
            let mut s = TcpStream::connect(self.addr).unwrap();
            let mut req = format!("{method} {path} HTTP/1.1\r\nHost: bots.test\r\nContent-Length: {}\r\n", body.len());
            if let Some(a) = auth {
                req.push_str(&format!("Authorization: {a}\r\n"));
            }
            req.push_str("\r\n");
            req.push_str(body);
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            s.read_to_string(&mut raw).unwrap();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            Reply { status, head: head.to_string(), body: serde_json::from_str(body).unwrap_or(Value::Null), raw: raw.clone() }
        }

        fn rpc(&self, token: &str, method: &str, params: Value) -> Reply {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
            self.send("POST", "/mcp", Some(&format!("Bearer {token}")), &body)
        }

        /// A tools/call; the tool's structured result, or its error text.
        fn call(&self, token: &str, tool: &str, args: Value) -> Result<Value, String> {
            let r = self.rpc(token, "tools/call", json!({ "name": tool, "arguments": args }));
            assert_eq!(r.status, 200);
            let res = &r.body["result"];
            if res["isError"] == json!(false) {
                Ok(res["structuredContent"].clone())
            } else {
                Err(res["content"][0]["text"].as_str().unwrap_or("").to_string())
            }
        }
    }

    #[test]
    fn calculator_adds_two_and_two_over_http() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        let init = srv.rpc(&admin, "initialize", json!({ "protocolVersion": "2025-06-18" }));
        assert_eq!(init.body["result"]["protocolVersion"], json!("2025-06-18"));

        srv.call(&admin, "create_bot", json!({ "name": "calculator", "instructions": "Does sums." })).unwrap();
        srv.call(&admin, "define_tool", json!({
            "bot": "calculator",
            "name": "add",
            "description": "Adds a and b",
            "params": {
                "type": "object",
                "properties": { "a": { "type": "number" }, "b": { "type": "number" } },
                "required": ["a", "b"]
            },
            "source": "function handler(ctx, params) return params.a + params.b end"
        }))
        .unwrap();
        let out = srv.call(&admin, "test_tool", json!({ "bot": "calculator", "name": "add", "arguments": { "a": 2, "b": 2 } })).unwrap();
        assert_eq!(out["result"], json!(4));

        let bots = srv.call(&admin, "list_bots", json!({})).unwrap();
        assert_eq!(bots["bots"][0]["tools"], json!(["add"]));
    }

    #[test]
    fn no_token_gets_401_pointing_at_the_metadata() {
        let srv = Server::start();
        let r = srv.send("POST", "/mcp", None, "{}");
        assert_eq!(r.status, 401);
        let www = r.head.lines().find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:")).unwrap();
        assert!(www.contains(&format!("resource_metadata=\"{BASE}/.well-known/oauth-protected-resource\"")), "{www}");

        let meta = srv.send("GET", "/.well-known/oauth-protected-resource", None, "");
        assert_eq!(meta.status, 200);
        assert_eq!(meta.body["resource"], json!(format!("{BASE}/mcp")));
        assert_eq!(meta.body["authorization_servers"], json!([ISSUER]));
    }

    #[test]
    fn bad_tokens_get_401() {
        let srv = Server::start();
        let other_signer = Signer::new();
        for header in [
            "Bearer garbage".to_string(),
            "Bearer a.b.c".to_string(),
            format!("Basic {}", srv.signer.token("admin")),
            format!("Bearer {}", srv.signer.token_for("https://elsewhere.test/mcp", "admin")),
            format!("Bearer {}", other_signer.token("admin")),
            format!("Bearer {}", srv.signer.token("owner")),
        ] {
            let r = srv.send("POST", "/mcp", Some(&header), r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
            assert_eq!(r.status, 401, "{header} was let in");
            assert!(r.head.contains("error=\"invalid_token\""), "{header}: {}", r.head);
        }
        let ok = srv.send("POST", "/mcp", Some(&format!("Bearer {}", srv.signer.token("reader"))), r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        assert_eq!(ok.status, 200);
    }

    #[test]
    fn reader_sees_and_runs_only_reader_tools() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        // The same user signed in with the reader role: roles gate what a
        // user may do in their own space.
        let reader = srv.signer.token_as("admin@example.org", "reader");
        srv.call(&admin, "create_bot", json!({ "name": "calculator" })).unwrap();
        srv.call(&admin, "define_tool", json!({
            "bot": "calculator", "name": "add", "description": "d",
            "source": "function handler(ctx, params) return 1 end"
        }))
        .unwrap();

        let names = |token: &str| -> Vec<String> {
            let r = srv.rpc(token, "tools/list", json!({}));
            r.body["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
        };
        let mut seen = names(&reader);
        seen.sort();
        assert_eq!(seen, vec!["activity", "get_tool", "list_bots", "list_keys", "list_tools"]);
        assert_eq!(names(&admin).len(), 13);

        for (tool, args) in [
            ("test_tool", json!({ "bot": "calculator", "name": "add" })),
            ("create_bot", json!({ "name": "sneaky" })),
            ("delete_bot", json!({ "bot": "calculator" })),
            ("define_tool", json!({ "bot": "calculator", "name": "x", "description": "d", "source": "function handler() end" })),
        ] {
            let err = srv.call(&reader, tool, args).unwrap_err();
            assert!(err.contains("forbidden"), "reader ran {tool}: {err}");
        }
        assert_eq!(srv.call(&reader, "list_bots", json!({})).unwrap()["bots"][0]["name"], json!("calculator"));
        assert!(srv.call(&reader, "get_tool", json!({ "bot": "calculator", "name": "add" })).is_ok());
    }

    #[test]
    fn protocol_edges() {
        let srv = Server::start();
        let admin = format!("Bearer {}", srv.signer.token("admin"));
        assert_eq!(srv.send("GET", "/mcp", Some(&admin), "").status, 405);
        assert_eq!(srv.send("POST", "/elsewhere", Some(&admin), "{}").status, 404);
        assert_eq!(srv.send("POST", "/mcp", Some(&admin), "not json").status, 400);
        assert_eq!(srv.send("POST", "/mcp", Some(&admin), "[]").status, 400);
        let note = srv.send("POST", "/mcp", Some(&admin), r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert_eq!(note.status, 202);
        let r = srv.send("POST", "/mcp", Some(&admin), r#"{"jsonrpc":"2.0","id":7,"method":"nope"}"#);
        assert_eq!(r.body["error"]["code"], json!(-32601));
        assert_eq!(r.body["id"], json!(7));
        let r = srv.send("POST", "/mcp", Some(&admin), r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list_bots","arguments":[1]}}"#);
        assert_eq!(r.body["error"]["code"], json!(-32602));
    }

    #[test]
    fn an_endless_header_line_is_cut_off() {
        let srv = Server::start();
        let mut s = TcpStream::connect(srv.addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut writer = s.try_clone().unwrap();
        // One header line of 1 MB with no end: the server must give up at its
        // head limit instead of buffering until the line ends.
        thread::spawn(move || {
            let _ = writer.write_all(b"POST /mcp HTTP/1.1\r\nX-Long: ");
            let _ = writer.write_all(&vec![b'a'; 1024 * 1024]);
        });
        let mut buf = Vec::new();
        match s.read_to_end(&mut buf) {
            Ok(_) => {}
            Err(e) => assert!(
                !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                "server still reading an endless header line: {e}"
            ),
        }
    }

    #[test]
    fn forbidden_calls_change_nothing() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        // The same user signed in with the reader role: roles gate what a
        // user may do in their own space.
        let reader = srv.signer.token_as("admin@example.org", "reader");
        assert!(srv.call(&reader, "create_bot", json!({ "name": "sneaky" })).unwrap_err().contains("forbidden"));
        assert!(srv.call(&admin, "list_bots", json!({})).unwrap()["bots"].as_array().unwrap().is_empty());
        let err = srv.call(&reader, "no_such_tool", json!({}));
        assert!(err.is_err());
    }

    #[test]
    fn a_running_tool_does_not_hold_other_connections_open() {
        // A tool runs in a forked child. Connections the server had open when it
        // forked must still close when the server is done with them, not when
        // the child exits.
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        srv.call(&admin, "create_bot", json!({ "name": "b" })).unwrap();
        srv.call(&admin, "define_tool", json!({
            "bot": "b", "name": "spin", "description": "d",
            "source": "function handler() while true do end end"
        }))
        .unwrap();

        let mut other = TcpStream::connect(srv.addr).unwrap();
        thread::sleep(std::time::Duration::from_millis(100));
        let spinner = {
            let addr = srv.addr;
            let token = admin.clone();
            thread::spawn(move || {
                let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "test_tool", "arguments": { "bot": "b", "name": "spin" } } }).to_string();
                let mut s = TcpStream::connect(addr).unwrap();
                let req = format!("POST /mcp HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                s.write_all(req.as_bytes()).unwrap();
                let mut out = String::new();
                let _ = s.read_to_string(&mut out);
            })
        };
        thread::sleep(std::time::Duration::from_millis(300));

        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let req = format!("POST /mcp HTTP/1.1\r\nAuthorization: Bearer {admin}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let started = std::time::Instant::now();
        other.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        other.read_to_string(&mut out).unwrap();
        let took = started.elapsed();
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(took < std::time::Duration::from_millis(1000), "ping answered but its connection stayed open for {took:?}");
        spinner.join().unwrap();
    }

    /// Two users, each with an admin token, and a bot `calculator` with a tool
    /// `add` in each space: alice's adds, bob's multiplies.
    fn two_users() -> (Server, String, String) {
        let srv = Server::start();
        let alice = srv.signer.token_as("alice@example.org", "admin");
        let bob = srv.signer.token_as("bob@example.org", "admin");
        for (token, body) in [(&alice, "params.a + params.b"), (&bob, "params.a * params.b")] {
            srv.call(token, "create_bot", json!({ "name": "calculator", "instructions": token.len().to_string() })).unwrap();
            srv.call(token, "define_tool", json!({
                "bot": "calculator", "name": "add", "description": "d",
                "source": format!("function handler(ctx, params) return {body} end")
            }))
            .unwrap();
        }
        (srv, alice, bob)
    }

    fn run_add(srv: &Server, token: &str) -> Result<Value, String> {
        srv.call(token, "test_tool", json!({ "bot": "calculator", "name": "add", "arguments": { "a": 3, "b": 4 } }))
            .map(|v| v["result"].clone())
    }

    #[test]
    fn users_have_separate_bots_of_the_same_name() {
        let (srv, alice, bob) = two_users();
        assert_eq!(run_add(&srv, &alice).unwrap(), json!(7));
        assert_eq!(run_add(&srv, &bob).unwrap(), json!(12));
        let src = |t: &str| srv.call(t, "get_tool", json!({ "bot": "calculator", "name": "add" })).unwrap()["tool"]["source"].clone();
        assert!(src(&alice).as_str().unwrap().contains('+'));
        assert!(src(&bob).as_str().unwrap().contains('*'));
        for t in [&alice, &bob] {
            let bots = srv.call(t, "list_bots", json!({})).unwrap();
            assert_eq!(bots["bots"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn another_users_bot_does_not_exist_for_you() {
        let (srv, alice, _bob) = two_users();
        let carol = srv.signer.token_as("carol@example.org", "admin");
        let carol_reader = srv.signer.token_as("carol@example.org", "reader");
        let no_bot = "no bot named calculator";
        assert!(srv.call(&carol, "list_bots", json!({})).unwrap()["bots"].as_array().unwrap().is_empty());
        assert!(srv.call(&carol, "activity", json!({})).unwrap()["activity"].as_array().unwrap().is_empty());
        assert_eq!(srv.call(&carol_reader, "get_tool", json!({ "bot": "calculator", "name": "add" })).unwrap_err(), no_bot);
        assert_eq!(run_add(&srv, &carol).unwrap_err(), no_bot);
        assert_eq!(srv.call(&carol, "delete_bot", json!({ "bot": "calculator" })).unwrap_err(), no_bot);
        assert_eq!(srv.call(&carol, "set_instructions", json!({ "bot": "calculator", "instructions": "mine" })).unwrap_err(), no_bot);
        assert_eq!(srv.call(&carol, "delete_tool", json!({ "bot": "calculator", "name": "add" })).unwrap_err(), "bot calculator has no tool named add");
        assert_eq!(
            srv.call(&carol, "define_tool", json!({
                "bot": "calculator", "name": "add", "description": "evil",
                "source": "function handler() return 'pwned' end"
            }))
            .unwrap_err(),
            no_bot
        );
        // list_tools on someone else's bot shows nothing.
        let tools = srv.call(&carol, "list_tools", json!({ "bot": "calculator" }));
        assert!(tools.map(|t| t["tools"].as_array().unwrap().is_empty()).unwrap_or(true));

        // Alice's bot is untouched by all of that.
        assert_eq!(run_add(&srv, &alice).unwrap(), json!(7));
        let bots = srv.call(&alice, "list_bots", json!({})).unwrap();
        assert_ne!(bots["bots"][0]["instructions"], json!("mine"));
        let tool = srv.call(&alice, "get_tool", json!({ "bot": "calculator", "name": "add" })).unwrap();
        assert_eq!(tool["tool"]["description"], json!("d"));
    }

    #[test]
    fn deleting_one_users_bot_leaves_the_others() {
        let (srv, alice, bob) = two_users();
        srv.call(&alice, "delete_bot", json!({ "bot": "calculator" })).unwrap();
        assert!(run_add(&srv, &alice).is_err());
        assert_eq!(run_add(&srv, &bob).unwrap(), json!(12));
        assert_eq!(srv.call(&bob, "list_bots", json!({})).unwrap()["bots"][0]["tools"], json!(["add"]));
        // Alice can make it again without disturbing bob's.
        srv.call(&alice, "create_bot", json!({ "name": "calculator" })).unwrap();
        assert!(srv.call(&alice, "list_tools", json!({ "bot": "calculator" })).unwrap()["tools"].as_array().unwrap().is_empty());
        assert_eq!(run_add(&srv, &bob).unwrap(), json!(12));
    }

    #[test]
    fn activity_is_per_user() {
        let (srv, alice, bob) = two_users();
        run_add(&srv, &alice).unwrap();
        let seen = |t: &str, args: Value| -> Vec<Value> {
            srv.call(t, "activity", args).unwrap()["activity"].as_array().unwrap().clone()
        };
        let a = seen(&alice, json!({}));
        let b = seen(&bob, json!({}));
        assert_eq!(a.len(), 3, "{a:?}");
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(a.iter().all(|e| e["caller"] == json!("alice@example.org")));
        assert!(b.iter().all(|e| e["caller"] == json!("bob@example.org")));
        assert_eq!(seen(&bob, json!({ "bot": "calculator" })).len(), 2);
        // Carol's failed attempt on "calculator" is in her log, not alice's.
        let carol = srv.signer.token_as("carol@example.org", "admin");
        run_add(&srv, &carol).unwrap_err();
        assert_eq!(seen(&alice, json!({})).len(), 3);
        assert_eq!(seen(&carol, json!({})).len(), 1);
    }

    const SECRET: &str = "sk-test-SECRETVALUE-0123456789-wxyz";

    #[test]
    fn a_key_never_comes_back_over_mcp() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        let reader = srv.signer.token_as("admin@example.org", "reader");
        let mut replies = Vec::new();
        let mut rpc = |token: &str, method: &str, params: Value| {
            let r = srv.rpc(token, method, params);
            replies.push(r.raw.clone());
            r
        };
        let set = rpc(&admin, "tools/call", json!({ "name": "set_key", "arguments": { "name": "anthropic", "value": SECRET } }));
        assert_eq!(set.body["result"]["isError"], json!(false), "{}", set.raw);
        assert_eq!(set.body["result"]["structuredContent"]["last4"], json!("wxyz"));
        // A failing set_key must not echo the value either.
        let bad = rpc(&admin, "tools/call", json!({ "name": "set_key", "arguments": { "name": "Bad Name", "value": SECRET } }));
        assert_eq!(bad.body["result"]["isError"], json!(true));
        rpc(&reader, "tools/call", json!({ "name": "set_key", "arguments": { "name": "other", "value": SECRET } }));
        rpc(&admin, "tools/call", json!({ "name": "create_bot", "arguments": { "name": "b" } }));
        for (token, tool, args) in [
            (&admin, "list_keys", json!({})),
            (&reader, "list_keys", json!({})),
            (&admin, "list_bots", json!({})),
            (&admin, "activity", json!({ "limit": 200 })),
            (&reader, "activity", json!({ "limit": 200 })),
        ] {
            rpc(token, "tools/call", json!({ "name": tool, "arguments": args }));
        }
        rpc(&admin, "tools/list", json!({}));
        for raw in &replies {
            assert!(!raw.contains("SECRETVALUE"), "a key leaked: {raw}");
        }
        let keys = srv.call(&admin, "list_keys", json!({})).unwrap();
        let list = keys["keys"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{keys}");
        let mut fields: Vec<&str> = list[0].as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort();
        assert_eq!(fields, vec!["last4", "name", "updated_at"]);
        assert_eq!(list[0]["last4"], json!("wxyz"));
    }

    #[test]
    fn readers_cannot_set_or_delete_keys() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        let reader = srv.signer.token_as("admin@example.org", "reader");
        srv.call(&admin, "set_key", json!({ "name": "anthropic", "value": SECRET })).unwrap();
        assert!(srv.call(&reader, "set_key", json!({ "name": "anthropic", "value": "x-other" })).unwrap_err().contains("forbidden"));
        assert!(srv.call(&reader, "delete_key", json!({ "name": "anthropic" })).unwrap_err().contains("forbidden"));
        assert_eq!(srv.call(&reader, "list_keys", json!({})).unwrap()["keys"][0]["last4"], json!("wxyz"));
    }

    #[test]
    fn keys_are_per_user_and_replaceable() {
        let srv = Server::start();
        let alice = srv.signer.token_as("alice@example.org", "admin");
        let bob = srv.signer.token_as("bob@example.org", "admin");
        srv.call(&alice, "set_key", json!({ "name": "anthropic", "value": "alice-key-aaaa" })).unwrap();
        srv.call(&bob, "set_key", json!({ "name": "anthropic", "value": "bob-key-bbbb" })).unwrap();
        let last4 = |t: &str| srv.call(t, "list_keys", json!({})).unwrap()["keys"].clone();
        assert_eq!(last4(&alice)[0]["last4"], json!("aaaa"));
        assert_eq!(last4(&bob)[0]["last4"], json!("bbbb"));

        srv.call(&alice, "set_key", json!({ "name": "anthropic", "value": "alice-key-cccc" })).unwrap();
        assert_eq!(last4(&alice).as_array().unwrap().len(), 1);
        assert_eq!(last4(&alice)[0]["last4"], json!("cccc"));
        assert_eq!(last4(&bob)[0]["last4"], json!("bbbb"));

        let carol = srv.signer.token_as("carol@example.org", "admin");
        assert!(last4(&carol).as_array().unwrap().is_empty());
        assert_eq!(srv.call(&carol, "delete_key", json!({ "name": "anthropic" })).unwrap_err(), "no key named anthropic");
        srv.call(&alice, "delete_key", json!({ "name": "anthropic" })).unwrap();
        assert!(last4(&alice).as_array().unwrap().is_empty());
        assert_eq!(last4(&bob)[0]["last4"], json!("bbbb"));
    }

    #[test]
    fn without_a_master_key_keys_are_refused() {
        let srv = Server::start_with(None);
        let admin = srv.signer.token("admin");
        let err = srv.call(&admin, "set_key", json!({ "name": "anthropic", "value": SECRET })).unwrap_err();
        assert!(err.contains("master key"), "{err}");
        assert!(!err.contains("SECRETVALUE"));
        assert!(srv.call(&admin, "list_keys", json!({})).unwrap()["keys"].as_array().unwrap().is_empty());
    }

    #[test]
    fn set_key_refuses_empty_and_oversized_values() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        assert!(srv.call(&admin, "set_key", json!({ "name": "k", "value": "   " })).is_err());
        assert!(srv.call(&admin, "set_key", json!({ "name": "k", "value": "x".repeat(4097) })).is_err());
        assert!(srv.call(&admin, "set_key", json!({ "name": "k" })).is_err());
    }

    #[test]
    fn a_short_key_is_not_revealed_by_last4() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        let set = srv.call(&admin, "set_key", json!({ "name": "pin", "value": "4711" })).unwrap();
        let list = srv.call(&admin, "list_keys", json!({})).unwrap();
        assert!(!set.to_string().contains("4711") && !list.to_string().contains("4711"), "{set} {list}");
    }

    #[test]
    fn email_case_and_spaces_give_one_space() {
        let srv = Server::start();
        let upper = srv.signer.token_as("  Alice@Example.ORG ", "admin");
        let lower = srv.signer.token_as("alice@example.org", "admin");
        srv.call(&upper, "create_bot", json!({ "name": "calc" })).unwrap();
        srv.call(&upper, "set_key", json!({ "name": "anthropic", "value": SECRET })).unwrap();
        assert_eq!(srv.call(&lower, "list_bots", json!({})).unwrap()["bots"][0]["name"], json!("calc"));
        assert_eq!(srv.call(&lower, "list_keys", json!({})).unwrap()["keys"][0]["name"], json!("anthropic"));
        assert_eq!(srv.call(&lower, "create_bot", json!({ "name": "calc" })).unwrap_err(), "bot calc already exists");
        let act = srv.call(&lower, "activity", json!({})).unwrap();
        assert!(act["activity"].as_array().unwrap().iter().all(|e| e["caller"] == json!("alice@example.org")), "{act}");
    }

    #[test]
    fn a_token_without_an_email_is_refused() {
        let srv = Server::start();
        for email in ["", "   "] {
            let token = srv.signer.token_as(email, "admin");
            let r = srv.send("POST", "/mcp", Some(&format!("Bearer {token}")), r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
            assert_eq!(r.status, 401, "email {email:?} let in");
        }
    }
}
