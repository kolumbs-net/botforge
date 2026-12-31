//! botforge engine: an MCP server that keeps each user's bots and their Lua tools.

mod access;
mod agent;
mod chat;
mod keys;
mod lua;
mod mcp;
mod net;
mod ops;
mod provider;
mod store;
mod web;
mod whatsapp;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};

use access::Auth;
use store::Store;
use whatsapp::Meta;

#[tokio::main]
async fn main() {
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

    let store = Arc::new(Mutex::new(store));
    let public_url = var("BOTFORGE_PUBLIC_URL", "http://localhost:9700");
    let mut app = app(store.clone(), Auth::from_env(), Meta::new(whatsapp::GRAPH, &public_url));
    // The profile page is the root of the same address, so it needs a host
    // name that is botforge's alone.
    match web::Web::new(&public_url, Auth::from_env(), store, web::post_over_https()) {
        Ok(web) => app = app.merge(web::app(web)),
        Err(e) => eprintln!("botforge: running without the profile page: {e}"),
    }

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| fatal(&format!("cannot listen on {addr}: {e}")));
    if let Err(e) = axum::serve(listener, app).await {
        fatal(&format!("server stopped: {e}"));
    }
}

fn fatal(message: &str) -> ! {
    eprintln!("botforge: {message}");
    std::process::exit(1);
}

/// What MCP clients use: the protected-resource metadata, and the MCP
/// endpoint behind the sign-in layer. Beside it, the public chats and WhatsApp.
fn app(store: Arc<Mutex<Store>>, auth: Auth, meta: Meta) -> Router {
    let (auth, meta) = (Arc::new(auth), Arc::new(meta));
    // Behind the reverse proxy the Host header is the upstream address or the
    // public one; requests are authenticated, so any Host is accepted.
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(1024 * 1024)
        .disable_allowed_hosts();
    let engine = mcp::Engine::new(store.clone(), meta.clone());
    let mcp = StreamableHttpService::new(move || Ok(engine.clone()), Arc::new(NeverSessionManager::default()), config);
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(metadata))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(metadata))
        .nest_service(
            "/mcp",
            tower::ServiceBuilder::new()
                .layer(axum::middleware::from_fn_with_state((auth.clone(), store.clone()), access::require_caller))
                .service(mcp),
        )
        .with_state(auth)
        .merge(chat::app(store.clone()))
        .merge(whatsapp::app(store, meta))
}

async fn metadata(State(auth): State<Arc<Auth>>) -> impl axum::response::IntoResponse {
    ([(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], axum::Json(auth.metadata()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};
    use std::time::{Duration, Instant};
    use tower::ServiceExt;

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
            self.sign_for(aud, &format!("id of {}", email.trim().to_lowercase()), email, json!([email]), role)
        }

        /// A token that says all this about its user.
        pub fn sign(&self, sub: &str, email: &str, emails: Value, role: &str) -> String {
            self.sign_for(&format!("{BASE}/mcp"), sub, email, emails, role)
        }

        fn sign_for(&self, aud: &str, sub: &str, email: &str, emails: Value, role: &str) -> String {
            let now = chrono::Utc::now().timestamp();
            let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
            let head = enc(json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": KID }));
            let claims = enc(json!({
                "iss": ISSUER, "sub": sub, "emails": emails, "aud": aud, "exp": now + 600, "iat": now,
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

    /// The whole router, driven in-process.
    #[derive(Clone)]
    struct Server {
        app: Router,
        store: Arc<Mutex<Store>>,
        signer: Arc<Signer>,
    }

    struct Reply {
        status: StatusCode,
        headers: axum::http::HeaderMap,
        body: Value,
        raw: String,
    }

    impl Server {
        fn start() -> Self {
            Self::start_with(Some(crate::keys::Vault::from_hex(&"11".repeat(32)).unwrap()))
        }

        fn start_with(vault: Option<crate::keys::Vault>) -> Self {
            let signer = Signer::new();
            let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap().with_vault(vault)));
            let app = app(store.clone(), signer.auth(), Meta::new("http://127.0.0.1:9", BASE));
            Self { app, store, signer: Arc::new(signer) }
        }

        /// Store a key as the profile page does.
        fn save_key(&self, email: &str, name: &str, value: &str) -> Result<Value, String> {
            let args = json!({ "name": name, "value": value });
            let caller = access::Caller::named(email, access::Role::Admin);
            ops::call("set_key", args.as_object().unwrap(), &caller, &self.store)
        }

        async fn send(&self, method: &str, path: &str, auth: Option<&str>, body: &str) -> Reply {
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "bots.test")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("MCP-Protocol-Version", "2025-06-18");
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            let res = self.app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
            let status = res.status();
            let headers = res.headers().clone();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
            let raw = String::from_utf8_lossy(&bytes).into_owned();
            let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
            Reply { status, headers, body, raw }
        }

        async fn rpc(&self, token: &str, method: &str, params: Value) -> Reply {
            let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
            self.send("POST", "/mcp", Some(&format!("Bearer {token}")), &body).await
        }

        /// A tools/call; the tool's structured result, or its error text.
        async fn call(&self, token: &str, tool: &str, args: Value) -> Result<Value, String> {
            let r = self.rpc(token, "tools/call", json!({ "name": tool, "arguments": args })).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
            let res = &r.body["result"];
            if res.is_null() {
                return Err(r.body["error"]["message"].as_str().unwrap_or("").to_string());
            }
            if res["isError"] == json!(true) {
                Err(res["content"][0]["text"].as_str().unwrap_or("").to_string())
            } else {
                Ok(res["structuredContent"].clone())
            }
        }
    }

    #[tokio::test]
    async fn calculator_adds_two_and_two_over_http() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        srv.call(&admin, "create_bot", json!({ "name": "calculator", "instructions": "Does sums." })).await.unwrap();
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
        .await
        .unwrap();
        let out = srv
            .call(&admin, "test_tool", json!({ "bot": "calculator", "name": "add", "arguments": { "a": 2, "b": 2 } }))
            .await
            .unwrap();
        assert_eq!(out["result"], json!(4));

        let bots = srv.call(&admin, "list_bots", json!({})).await.unwrap();
        assert_eq!(bots["bots"][0]["tools"], json!(["add"]));
    }

    #[tokio::test]
    async fn no_token_gets_401_pointing_at_the_metadata() {
        let srv = Server::start();
        let r = srv.send("POST", "/mcp", None, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let www = r.headers.get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
        assert!(www.contains(&format!("resource_metadata=\"{BASE}/.well-known/oauth-protected-resource\"")), "{www}");

        let meta = srv.send("GET", "/.well-known/oauth-protected-resource", None, "").await;
        assert_eq!(meta.status, StatusCode::OK);
        assert_eq!(meta.body["resource"], json!(format!("{BASE}/mcp")));
        assert_eq!(meta.body["authorization_servers"], json!([ISSUER]));
    }

    #[tokio::test]
    async fn bad_tokens_get_401() {
        let srv = Server::start();
        let other_signer = Signer::new();
        let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        for header in [
            "Bearer garbage".to_string(),
            format!("Basic {}", srv.signer.token("admin")),
            format!("Bearer {}", srv.signer.token_for("https://elsewhere.test/mcp", "admin")),
            format!("Bearer {}", other_signer.token("admin")),
            format!("Bearer {}", srv.signer.token("owner")),
            format!("Bearer {}", srv.signer.token_as("", "admin")),
        ] {
            let r = srv.send("POST", "/mcp", Some(&header), ping).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{header} was let in");
            let www = r.headers.get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
            assert!(www.contains("error=\"invalid_token\""), "{header}: {www}");
        }
        let ok = srv.send("POST", "/mcp", Some(&format!("Bearer {}", srv.signer.token("reader"))), ping).await;
        assert_eq!(ok.status, StatusCode::OK, "{}", ok.raw);
    }

    #[tokio::test]
    async fn reader_sees_and_runs_only_reader_tools() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        // The same user signed in with the reader role: roles gate what a
        // user may do in their own space.
        let reader = srv.signer.token_as("admin@example.org", "reader");
        srv.call(&admin, "create_bot", json!({ "name": "calculator" })).await.unwrap();
        srv.call(&admin, "define_tool", json!({
            "bot": "calculator", "name": "add", "description": "d",
            "source": "function handler(ctx, params) return 1 end"
        }))
        .await
        .unwrap();

        let names = async |token: &str| -> Vec<String> {
            let r = srv.rpc(token, "tools/list", json!({})).await;
            let mut n: Vec<String> = r.body["result"]["tools"]
                .as_array()
                .unwrap_or_else(|| panic!("{}", r.raw))
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect();
            n.sort();
            n
        };
        assert_eq!(names(&reader).await, vec!["activity", "ask_bot", "get_tool", "list_bots", "list_keys", "list_tools", "list_whatsapp"]);
        assert_eq!(names(&admin).await.len(), 21);

        for (tool, args) in [
            ("test_tool", json!({ "bot": "calculator", "name": "add" })),
            ("create_bot", json!({ "name": "sneaky" })),
            ("delete_bot", json!({ "bot": "calculator" })),
            ("define_tool", json!({ "bot": "calculator", "name": "x", "description": "d", "source": "function handler() end" })),
            ("delete_key", json!({ "name": "anthropic" })),
            ("set_memory", json!({ "bot": "calculator", "messages": 4 })),
            ("set_greeting", json!({ "bot": "calculator", "greeting": "Hi" })),
            ("set_access", json!({ "bot": "calculator", "signed_in": "anyone" })),
            ("set_model", json!({ "bot": "calculator", "provider": "anthropic", "model": "test-model" })),
            ("ask_bot", json!({ "bot": "calculator", "message": "hello" })),
        ] {
            let err = srv.call(&reader, tool, args).await.unwrap_err();
            assert!(err.contains("forbidden"), "reader ran {tool}: {err}");
        }
        // Nothing the reader tried took effect.
        let bots = srv.call(&reader, "list_bots", json!({})).await.unwrap();
        assert_eq!(bots["bots"].as_array().unwrap().len(), 1, "{bots}");
        assert_eq!(bots["bots"][0]["tools"], json!(["add"]));
        assert!(srv.call(&admin, "list_keys", json!({})).await.unwrap()["keys"].as_array().unwrap().is_empty());
        assert!(srv.call(&reader, "get_tool", json!({ "bot": "calculator", "name": "add" })).await.is_ok());
    }

    /// Two users, each with an admin token, and a bot `calculator` with a tool
    /// `add` in each space: alice's adds, bob's multiplies.
    async fn two_users() -> (Server, String, String) {
        let srv = Server::start();
        let alice = srv.signer.token_as("alice@example.org", "admin");
        let bob = srv.signer.token_as("bob@example.org", "admin");
        for (token, body) in [(&alice, "params.a + params.b"), (&bob, "params.a * params.b")] {
            srv.call(token, "create_bot", json!({ "name": "calculator" })).await.unwrap();
            srv.call(token, "define_tool", json!({
                "bot": "calculator", "name": "add", "description": "d",
                "source": format!("function handler(ctx, params) return {body} end")
            }))
            .await
            .unwrap();
        }
        (srv, alice, bob)
    }

    async fn run_add(srv: &Server, token: &str) -> Result<Value, String> {
        srv.call(token, "test_tool", json!({ "bot": "calculator", "name": "add", "arguments": { "a": 3, "b": 4 } }))
            .await
            .map(|v| v["result"].clone())
    }

    #[tokio::test]
    async fn users_have_separate_bots_of_the_same_name() {
        let (srv, alice, bob) = two_users().await;
        assert_eq!(run_add(&srv, &alice).await.unwrap(), json!(7));
        assert_eq!(run_add(&srv, &bob).await.unwrap(), json!(12));
        for t in [&alice, &bob] {
            let bots = srv.call(t, "list_bots", json!({})).await.unwrap();
            assert_eq!(bots["bots"].as_array().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn another_users_bot_does_not_exist_for_you() {
        let (srv, alice, _bob) = two_users().await;
        let carol = srv.signer.token_as("carol@example.org", "admin");
        let no_bot = "no bot named calculator";
        assert!(srv.call(&carol, "list_bots", json!({})).await.unwrap()["bots"].as_array().unwrap().is_empty());
        assert!(srv.call(&carol, "activity", json!({})).await.unwrap()["activity"].as_array().unwrap().is_empty());
        assert_eq!(srv.call(&carol, "get_tool", json!({ "bot": "calculator", "name": "add" })).await.unwrap_err(), no_bot);
        assert_eq!(run_add(&srv, &carol).await.unwrap_err(), no_bot);
        assert_eq!(srv.call(&carol, "delete_bot", json!({ "bot": "calculator" })).await.unwrap_err(), no_bot);
        assert_eq!(
            srv.call(&carol, "set_instructions", json!({ "bot": "calculator", "instructions": "mine" })).await.unwrap_err(),
            no_bot
        );
        assert!(srv.call(&carol, "delete_tool", json!({ "bot": "calculator", "name": "add" })).await.is_err());
        assert_eq!(
            srv.call(&carol, "define_tool", json!({
                "bot": "calculator", "name": "add", "description": "evil",
                "source": "function handler() return 'pwned' end"
            }))
            .await
            .unwrap_err(),
            no_bot
        );

        // Alice's bot is untouched by all of that.
        assert_eq!(run_add(&srv, &alice).await.unwrap(), json!(7));
        let bots = srv.call(&alice, "list_bots", json!({})).await.unwrap();
        assert_ne!(bots["bots"][0]["instructions"], json!("mine"));
    }

    #[tokio::test]
    async fn email_case_and_spaces_give_one_space() {
        let srv = Server::start();
        let upper = srv.signer.token_as("  Alice@Example.ORG ", "admin");
        let lower = srv.signer.token_as("alice@example.org", "admin");
        srv.call(&upper, "create_bot", json!({ "name": "calc" })).await.unwrap();
        assert_eq!(srv.call(&lower, "list_bots", json!({})).await.unwrap()["bots"][0]["name"], json!("calc"));
    }

    const SECRET: &str = "sk-test-SECRETVALUE-0123456789-wxyz";

    #[tokio::test]
    async fn a_key_never_comes_back_over_mcp() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        let reader = srv.signer.token_as("admin@example.org", "reader");
        let mut replies = Vec::new();
        let set = srv.save_key("admin@example.org", "anthropic", SECRET).unwrap();
        assert_eq!(set["last4"], json!("wxyz"));
        // Keys are added on the profile page only, so no key passes through a chat.
        for token in [&admin, &reader] {
            let args = json!({ "name": "other", "value": SECRET });
            let r = srv.rpc(token, "tools/call", json!({ "name": "set_key", "arguments": args })).await;
            assert!(!r.body["error"].is_null(), "{}", r.raw);
            replies.push(r.raw);
        }
        srv.call(&admin, "create_bot", json!({ "name": "b" })).await.unwrap();
        for (token, tool, args) in [
            (&admin, "list_keys", json!({})),
            (&reader, "list_keys", json!({})),
            (&admin, "list_bots", json!({})),
            (&admin, "activity", json!({ "limit": 200 })),
            (&reader, "activity", json!({ "limit": 200 })),
        ] {
            replies.push(srv.rpc(token, "tools/call", json!({ "name": tool, "arguments": args })).await.raw);
        }
        replies.push(srv.rpc(&admin, "tools/list", json!({})).await.raw);
        for raw in &replies {
            assert!(!raw.contains("SECRETVALUE"), "a key leaked: {raw}");
        }
        let keys = srv.call(&admin, "list_keys", json!({})).await.unwrap();
        let list = keys["keys"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{keys}");
        let mut fields: Vec<&str> = list[0].as_object().unwrap().keys().map(String::as_str).collect();
        fields.sort();
        assert_eq!(fields, vec!["last4", "name", "updated_at"]);
    }

    #[tokio::test]
    async fn keys_are_per_user() {
        let srv = Server::start();
        let alice = srv.signer.token_as("alice@example.org", "admin");
        let bob = srv.signer.token_as("bob@example.org", "admin");
        srv.save_key("alice@example.org", "anthropic", "sk-alice-key-0000-aaaa").unwrap();
        let keys = |t: String| {
            let srv = srv.clone();
            async move { srv.call(&t, "list_keys", json!({})).await.unwrap()["keys"].clone() }
        };
        assert_eq!(keys(alice.clone()).await[0]["last4"], json!("aaaa"));
        assert!(keys(bob.clone()).await.as_array().unwrap().is_empty());
        assert!(srv.call(&bob, "delete_key", json!({ "name": "anthropic" })).await.is_err());
        assert_eq!(keys(alice).await[0]["last4"], json!("aaaa"));
    }

    #[tokio::test]
    async fn keys_are_refused_without_a_master_key_or_when_short() {
        let srv = Server::start_with(None);
        let err = srv.save_key("admin@example.org", "anthropic", SECRET).unwrap_err();
        assert!(err.contains("master key"), "{err}");
        assert!(!err.contains("SECRETVALUE"));

        let srv = Server::start();
        let admin = srv.signer.token("admin");
        assert!(srv.save_key("admin@example.org", "pin", &"x".repeat(19)).is_err());
        assert!(srv.call(&admin, "list_keys", json!({})).await.unwrap()["keys"].as_array().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_long_running_tool_does_not_block_another_request() {
        let srv = Server::start();
        let admin = srv.signer.token("admin");
        srv.call(&admin, "create_bot", json!({ "name": "b" })).await.unwrap();
        srv.call(&admin, "define_tool", json!({
            "bot": "b", "name": "spin", "description": "d",
            "source": "function handler() while true do end end"
        }))
        .await
        .unwrap();

        let spinner = {
            let (srv, token) = (srv.clone(), admin.clone());
            tokio::spawn(async move { srv.call(&token, "test_tool", json!({ "bot": "b", "name": "spin" })).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = Instant::now();
        srv.call(&admin, "list_bots", json!({})).await.unwrap();
        srv.call(&admin, "create_bot", json!({ "name": "meanwhile" })).await.unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1000), "requests waited {took:?} for a running tool");
        let err = spinner.await.unwrap().unwrap_err();
        assert!(err.contains("time limit"), "{err}");
    }
}
