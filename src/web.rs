//! The profile page: a small site at the root of botforge's address, where a
//! signed-in user adds, replaces and deletes their API keys, so no key has to pass
//! through a chat.
//!
//! The browser signs in through the same sign-in server as MCP clients, as an
//! ordinary OAuth 2.1 client with PKCE. The access token is checked once and
//! dropped; from then on a session cookie of this site stands for the user.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Form, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::access::{Auth, Caller, Role};
use crate::ops;
use crate::store::{KeyInfo, Store};

const SESSION_TTL: Duration = Duration::from_secs(4 * 3600);
/// How long a started sign-in may take.
const SIGNIN_TTL: Duration = Duration::from_secs(600);
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION: &str = "botforge_session";
const SIGNIN: &str = "botforge_signin";

/// What a request to the sign-in server carries.
pub enum Body {
    Json(Value),
    Form(Vec<(&'static str, String)>),
}

/// POSTs to the sign-in server and returns the status and the JSON reply.
pub type Post = Box<dyn Fn(&str, Body) -> Result<(u16, Value), String> + Send + Sync>;

struct Session {
    caller: Caller,
    expires: Instant,
}

pub struct Web {
    /// The page's own origin, e.g. `https://bots.example.org`.
    url: String,
    issuer: String,
    auth: Auth,
    store: Arc<Mutex<Store>>,
    post: Post,
    /// Signed-in browsers, by the hash of their cookie. A restart signs all out.
    sessions: Mutex<HashMap<Vec<u8>, Session>>,
    registering: Mutex<()>,
}

impl Web {
    /// `url` is botforge's address as browsers see it. It must be a whole
    /// host: cookies and the origin check cover everything on it.
    pub fn new(url: &str, auth: Auth, store: Arc<Mutex<Store>>, post: Post) -> Result<Self, String> {
        let url = url.trim_end_matches('/');
        let host = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"));
        if !host.is_some_and(|h| !h.is_empty() && !h.contains(['/', '?', '#', '@'])) {
            return Err(format!("{url:?} is not a host of its own, like https://bots.example.org"));
        }
        let issuer = auth.issuer.clone().ok_or("the profile page needs a sign-in server")?;
        Ok(Self {
            url: url.to_ascii_lowercase(),
            issuer,
            auth,
            store,
            post,
            sessions: Mutex::default(),
            registering: Mutex::default(),
        })
    }

    fn callback_url(&self) -> String {
        format!("{}/callback", self.url)
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// This site's client id at the sign-in server. It registers itself the
    /// first time and keeps the id, one per server and callback address.
    fn client_id(&self) -> Result<String, String> {
        let _one_at_a_time = self.registering.lock().unwrap_or_else(|e| e.into_inner());
        let callback = self.callback_url();
        if let Some(id) = self.store().oauth_client(&self.issuer, &callback)? {
            return Ok(id);
        }
        let (status, reply) = (self.post)(
            &format!("{}/register", self.issuer),
            Body::Json(json!({
                "client_name": "botforge profile page",
                "redirect_uris": [callback],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })),
        )?;
        let id = reply["client_id"]
            .as_str()
            .filter(|_| (200..300).contains(&status))
            .ok_or_else(|| format!("registering at the sign-in server failed ({status})"))?;
        self.store().put_oauth_client(&self.issuer, &callback, id)?;
        Ok(id.to_string())
    }

    /// Swap the one-time code for an access token, and read who it names.
    fn redeem(&self, code: String, verifier: String) -> Result<Caller, String> {
        let (status, reply) = (self.post)(
            &format!("{}/token", self.issuer),
            Body::Form(vec![
                ("grant_type", "authorization_code".into()),
                ("client_id", self.client_id()?),
                ("code", code),
                ("redirect_uri", self.callback_url()),
                ("code_verifier", verifier),
                ("resource", self.auth.resource.clone()),
            ]),
        )?;
        let token = reply["access_token"]
            .as_str()
            .filter(|_| status == 200)
            .ok_or_else(|| format!("the sign-in server gave no token ({status} {})", reply["error"]))?;
        self.auth
            .caller(Some(&format!("Bearer {token}")), &self.store)?
            .ok_or_else(|| "the token names no user".into())
    }

    fn open_session(&self, caller: Caller) -> Result<String, String> {
        let token = random_token()?;
        let now = Instant::now();
        let mut sessions = self.sessions();
        sessions.retain(|_, s| s.expires > now);
        sessions.insert(sha256(&token), Session { caller, expires: now + SESSION_TTL });
        Ok(token)
    }

    fn caller(&self, headers: &HeaderMap) -> Option<Caller> {
        let token = self.cookie(headers, SESSION)?;
        self.sessions()
            .get(&sha256(token))
            .filter(|s| s.expires > Instant::now())
            .map(|s| s.caller.clone())
    }

    fn https(&self) -> bool {
        self.url.starts_with("https://")
    }

    /// `__Host-` makes the browser refuse the cookie from any other host, a
    /// sibling subdomain included. It needs https, so not when run locally.
    fn cookie_name(&self, name: &str) -> String {
        if self.https() { format!("__Host-{name}") } else { name.to_string() }
    }

    fn cookie<'h>(&self, headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
        let name = self.cookie_name(name);
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v)
    }

    fn set_cookie(&self, name: &str, value: &str, ttl: Duration) -> (header::HeaderName, String) {
        let secure = if self.https() { "; Secure" } else { "" };
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
            self.cookie_name(name),
            ttl.as_secs()
        );
        (header::SET_COOKIE, cookie)
    }

    fn clear_cookie(&self, name: &str) -> (header::HeaderName, String) {
        self.set_cookie(name, "", Duration::ZERO)
    }
}

/// The real [`Post`], over the network.
pub fn post_over_https() -> Post {
    let client = crate::net::client(CALL_TIMEOUT);
    Box::new(move |url, body| {
        let sent = match body {
            Body::Json(v) => client.post(url).header("content-type", "application/json").send(v.to_string()),
            Body::Form(fields) => client.post(url).send_form(fields),
        };
        let mut reply = sent.map_err(|e| format!("cannot reach the sign-in server: {e}"))?;
        let status = reply.status().as_u16();
        let text = reply
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("cannot read the sign-in server's answer: {e}"))?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
    })
}

pub fn app(web: Web) -> Router {
    let web = Arc::new(web);
    Router::new()
        .route("/", get(profile))
        .route("/style.css", get(style))
        .route("/signin", get(signin))
        .route("/callback", get(callback))
        .route("/keys", post(set_key))
        .route("/keys/delete", post(delete_key))
        .route("/signout", post(signout))
        .layer(axum::middleware::from_fn_with_state(web.clone(), guard))
        .with_state(web)
}

/// Every request passes here: a change must come from this site's own pages,
/// and every reply tells the browser to run nothing, keep nothing and let no
/// other site frame it.
async fn guard(State(web): State<Arc<Web>>, req: Request, next: Next) -> Response {
    let changes = !req.method().is_safe();
    let own = req.headers().get(header::ORIGIN).is_some_and(|o| o.as_bytes() == web.url.as_bytes());
    let mut res = if changes && !own {
        failure(StatusCode::FORBIDDEN, "This request did not come from the profile page.")
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Not no-referrer: with it browsers send `Origin: null` on forms.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    res
}

async fn style() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("web.css"))
}

/// Run what waits on the network or the database off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| Err(format!("request failed: {e}")))
}

// --- signing in and out

async fn signin(State(web): State<Arc<Web>>) -> Response {
    let started = blocking({
        let web = web.clone();
        move || Ok((web.client_id()?, random_token()?, random_token()?))
    })
    .await;
    let (client_id, state, verifier) = match started {
        Ok(s) => s,
        Err(e) => return signin_failed(&web, &e),
    };
    let challenge = URL_SAFE_NO_PAD.encode(sha256(&verifier));
    let query = [
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", &web.callback_url()),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("resource", &web.auth.resource),
    ]
    .map(|(k, v)| format!("{k}={}", percent(v)))
    .join("&");
    (
        [web.set_cookie(SIGNIN, &format!("{state}.{verifier}"), SIGNIN_TTL)],
        Redirect::to(&format!("{}/authorize?{query}", web.issuer)),
    )
        .into_response()
}

#[derive(Deserialize)]
struct Returned {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

async fn callback(State(web): State<Arc<Web>>, headers: HeaderMap, Query(back): Query<Returned>) -> Response {
    // Only the browser that started a sign-in may finish it.
    let Some((state, verifier)) = web.cookie(&headers, SIGNIN).and_then(|c| c.split_once('.')) else {
        return signin_failed(&web, "no sign-in in progress in this browser");
    };
    if back.state.as_deref() != Some(state) || back.iss.as_deref() != Some(web.issuer.as_str()) {
        return signin_failed(&web, "the answer belongs to another sign-in");
    }
    if let Some(error) = &back.error {
        return signin_failed(&web, &format!("the sign-in server answered {error:?}"));
    }
    let Some(code) = back.code else {
        return signin_failed(&web, "the sign-in server sent no code");
    };
    let opened = blocking({
        let (web, verifier) = (web.clone(), verifier.to_string());
        move || web.open_session(web.redeem(code, verifier)?)
    })
    .await;
    match opened {
        Ok(token) => (
            axum::response::AppendHeaders([web.set_cookie(SESSION, &token, SESSION_TTL), web.clear_cookie(SIGNIN)]),
            Redirect::to("/"),
        )
            .into_response(),
        Err(e) => signin_failed(&web, &e),
    }
}

async fn signout(State(web): State<Arc<Web>>, headers: HeaderMap) -> Response {
    if let Some(token) = web.cookie(&headers, SESSION) {
        web.sessions().remove(&sha256(token));
    }
    ([web.clear_cookie(SESSION)], Redirect::to("/")).into_response()
}

/// The reason goes to the log; the person can only try again.
fn signin_failed(web: &Web, reason: &str) -> Response {
    eprintln!("botforge: profile page sign-in failed: {reason}");
    let page = failure(StatusCode::BAD_REQUEST, "Signing in did not work. Please try again.");
    ([web.clear_cookie(SIGNIN)], page).into_response()
}

// --- the page and its forms

#[derive(Deserialize)]
struct Shown {
    done: Option<String>,
}

async fn profile(State(web): State<Arc<Web>>, headers: HeaderMap, Query(shown): Query<Shown>) -> Response {
    let Some(caller) = web.caller(&headers) else {
        return page(
            StatusCode::OK,
            "<h1>botforge</h1><p>Sign in to manage the API keys your bots use.</p>\
             <p><a class=\"button\" href=\"/signin\">Sign in</a></p>",
        );
    };
    let note = match shown.done.as_deref() {
        Some("saved") => "<p class=\"note\" role=\"status\">Key saved.</p>",
        Some("deleted") => "<p class=\"note\" role=\"status\">Key deleted.</p>",
        _ => "",
    };
    keys_page(web, caller, StatusCode::OK, note.to_string()).await
}

#[derive(Deserialize)]
struct NewKey {
    name: String,
    value: String,
}

async fn set_key(State(web): State<Arc<Web>>, headers: HeaderMap, Form(form): Form<NewKey>) -> Response {
    // Pasted keys often bring a space or a line break along.
    let args = json!({ "name": form.name.trim(), "value": form.value.trim() });
    change(web, &headers, "set_key", args, "/?done=saved").await
}

#[derive(Deserialize)]
struct OldKey {
    name: String,
}

async fn delete_key(State(web): State<Arc<Web>>, headers: HeaderMap, Form(form): Form<OldKey>) -> Response {
    change(web, &headers, "delete_key", json!({ "name": form.name }), "/?done=deleted").await
}

/// Do `op` for the signed-in user and show
/// the page again.
async fn change(web: Arc<Web>, headers: &HeaderMap, op: &'static str, args: Value, then: &str) -> Response {
    let Some(caller) = web.caller(headers) else {
        return failure(StatusCode::UNAUTHORIZED, "You are signed out, so nothing was changed. Sign in and try again.");
    };
    if caller.role < Role::Admin {
        return failure(StatusCode::FORBIDDEN, "Your role may not change keys.");
    }
    let done = blocking({
        let (web, caller) = (web.clone(), caller.clone());
        let args: Map<String, Value> = args.as_object().cloned().unwrap_or_default();
        move || {
            // Not repeated back: it may be a key pasted into the wrong field.
            if !args["name"].as_str().is_some_and(ops::valid_name) {
                return Err("a name is lowercase letters, digits and _, starting with a letter, at most 40".into());
            }
            ops::call(op, &args, &caller, &web.store)
        }
    })
    .await;
    match done {
        Ok(_) => Redirect::to(then).into_response(),
        Err(e) => {
            let note = format!("<p class=\"note error\" role=\"alert\">Not done: {}.</p>", escape(&e));
            keys_page(web, caller, StatusCode::BAD_REQUEST, note).await
        }
    }
}

async fn keys_page(web: Arc<Web>, caller: Caller, status: StatusCode, note: String) -> Response {
    let owner = caller.id.clone();
    match blocking(move || web.store().keys(&owner)).await {
        Ok(keys) => page(status, &keys_html(&caller, &keys, &note)),
        Err(e) => {
            eprintln!("botforge: profile page: {e}");
            failure(StatusCode::INTERNAL_SERVER_ERROR, "Your keys could not be read.")
        }
    }
}

const KEY_FIELD: &str = "type=\"password\" name=\"value\" required minlength=\"20\" autocomplete=\"off\"";

fn keys_html(caller: &Caller, keys: &[KeyInfo], note: &str) -> String {
    let may_change = caller.role >= Role::Admin;
    let mut list: String = keys.iter().map(|k| key_html(k, may_change)).collect();
    if list.is_empty() {
        list = "<li class=\"muted\">No keys yet.</li>".into();
    }
    let add = if may_change {
        format!(
            "<h2>Add a key</h2><form method=\"post\" action=\"/keys\">\
             <label for=\"name\">Name</label>\
             <input id=\"name\" name=\"name\" required maxlength=\"40\" pattern=\"[a-z][a-z0-9_]*\" \
             title=\"Lowercase letters, digits and _, starting with a letter\" list=\"providers\" \
             autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\">\
             <datalist id=\"providers\"><option value=\"anthropic\"><option value=\"openai\">\
             <option value=\"gemini\"><option value=\"mistral\"><option value=\"openrouter\"></datalist>\
             <label for=\"value\">API key</label><input id=\"value\" {KEY_FIELD}>\
             <button>Save key</button></form>\
             <p class=\"muted\">Name it after its provider: anthropic, openai, gemini, mistral or openrouter. \
             For WhatsApp, add your Meta app's access token as whatsapp_token and its app secret as whatsapp_secret. \
             A bot uses the key of that name unless you choose another. \
             Set a spending limit on the key at the provider; botforge has none.</p>"
        )
    } else {
        "<p class=\"muted\">Your role may see keys but not change them.</p>".into()
    };
    format!(
        "<header><h1>botforge</h1><form method=\"post\" action=\"/signout\">\
         <span class=\"muted\">{}</span> <button>Sign out</button></form></header>{note}\
         <h2>Your API keys</h2><p class=\"muted\">Keys are stored encrypted and never shown again.</p>\
         <ul>{list}</ul>{add}",
        escape(&caller.email)
    )
}

fn key_html(key: &KeyInfo, may_change: bool) -> String {
    let name = escape(&key.name);
    let forms = if may_change {
        format!(
            "<details><summary>Replace</summary><form method=\"post\" action=\"/keys\">\
             <input type=\"hidden\" name=\"name\" value=\"{name}\">\
             <label for=\"new-{name}\">New key for {name}</label><input id=\"new-{name}\" {KEY_FIELD}>\
             <button>Replace key</button></form></details>\
             <details><summary>Delete</summary><form method=\"post\" action=\"/keys/delete\">\
             <input type=\"hidden\" name=\"name\" value=\"{name}\">\
             <p>Bots that use {name} stop answering until you add it again.</p>\
             <button>Delete {name}</button></form></details>"
        )
    } else {
        String::new()
    };
    format!(
        "<li><div class=\"key\"><strong>{name}</strong><span class=\"muted\">ends in {} · set {}</span></div>{forms}</li>",
        escape(&key.last4),
        escape(key.updated_at.get(..10).unwrap_or(&key.updated_at))
    )
}

fn page(status: StatusCode, body: &str) -> Response {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>botforge</title><link rel=\"stylesheet\" href=\"/style.css\"></head>\
         <body><main>{body}</main></body></html>"
    );
    (status, Html(html)).into_response()
}

fn failure(status: StatusCode, message: &str) -> Response {
    page(
        status,
        &format!(
            "<h1>botforge</h1><p class=\"note error\" role=\"alert\">{}</p><p><a href=\"/\">Back</a></p>",
            escape(message)
        ),
    )
}

// --- helpers

pub fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| "no randomness")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn sha256(s: &str) -> Vec<u8> {
    digest(&SHA256, s.as_bytes()).as_ref().to_vec()
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Vault;
    use crate::tests::{BASE, ISSUER, Signer};
    use axum::http::Request;
    use tower::ServiceExt;

    const URL: &str = "https://keys.test";
    const VALUE: &str = "sk-test-SECRETVALUE-0123456789-wxyz";

    /// The page beside a fake sign-in server, which records what it is sent
    /// and answers any code with a token for the user the test names.
    struct Site {
        app: Router,
        store: Arc<Mutex<Store>>,
        signer: Signer,
        token: Arc<Mutex<String>>,
        sent: Arc<Mutex<Vec<(String, Value)>>>,
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        raw: String,
    }

    impl Reply {
        fn location(&self) -> &str {
            self.headers.get(header::LOCATION).map_or("", |v| v.to_str().unwrap())
        }

        fn set_cookies(&self) -> Vec<&str> {
            self.headers.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect()
        }

        /// The `name=value` a browser would send back for the cookie `name`.
        fn cookie(&self, name: &str) -> String {
            let start = format!("{name}=");
            let cookies = self.set_cookies();
            let set = cookies.iter().find(|c| c.starts_with(&start)).unwrap_or_else(|| panic!("no {name}: {cookies:?}"));
            set.split(';').next().unwrap().to_string()
        }

        /// A parameter of the redirect's query; its values here need no decoding.
        fn param(&self, name: &str) -> String {
            let (_, query) = self.location().split_once('?').unwrap();
            let pair = query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == name);
            pair.unwrap_or_else(|| panic!("no {name} in {query}")).1.to_string()
        }

        fn opens_a_session(&self) -> bool {
            self.set_cookies().iter().any(|c| c.contains("botforge_session="))
        }
    }

    /// Where the sign-in server sends the browser back to.
    fn answer(code: &str, state: &str) -> String {
        format!("/callback?code={code}&state={state}&iss={}", percent(ISSUER))
    }

    fn store() -> Arc<Mutex<Store>> {
        let vault = Vault::from_hex(&"11".repeat(32)).unwrap();
        Arc::new(Mutex::new(Store::open(":memory:").unwrap().with_vault(Some(vault))))
    }

    impl Site {
        fn start() -> Self {
            Self::start_with(URL, store())
        }

        fn start_with(url: &str, store: Arc<Mutex<Store>>) -> Self {
            let signer = Signer::new();
            let token = Arc::new(Mutex::new(String::new()));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let post: Post = Box::new({
                let (token, sent) = (token.clone(), sent.clone());
                move |url, body| {
                    let body = match body {
                        Body::Json(v) => v,
                        Body::Form(f) => f.into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<_, _>>().into(),
                    };
                    sent.lock().unwrap().push((url.to_string(), body));
                    match url.strip_prefix(ISSUER) {
                        Some("/register") => Ok((201, json!({ "client_id": "client-1" }))),
                        Some("/token") => Ok((200, json!({ "access_token": *token.lock().unwrap() }))),
                        _ => Err(format!("unexpected request to {url}")),
                    }
                }
            });
            let web = Web::new(url, signer.auth(), store.clone(), post).unwrap();
            Self { app: app(web), store, signer, token, sent }
        }

        async fn send(&self, method: &str, path: &str, cookie: &str, origin: Option<&str>, form: &str) -> Reply {
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie);
            if let Some(o) = origin {
                req = req.header(header::ORIGIN, o);
            }
            let res = self.app.clone().oneshot(req.body(axum::body::Body::from(form.to_string())).unwrap()).await.unwrap();
            let (status, headers) = (res.status(), res.headers().clone());
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
            Reply { status, headers, raw: String::from_utf8(bytes.to_vec()).unwrap() }
        }

        async fn get(&self, path: &str, cookie: &str) -> Reply {
            self.send("GET", path, cookie, None, "").await
        }

        async fn post(&self, path: &str, cookie: &str, form: &str) -> Reply {
            self.send("POST", path, cookie, Some(URL), form).await
        }

        /// Sign in as `email`; the session cookie to send from then on.
        async fn sign_in(&self, email: &str, role: &str) -> String {
            *self.token.lock().unwrap() = self.signer.token_as(email, role);
            let started = self.get("/signin", "").await;
            let back = answer("c1", &started.param("state"));
            let done = self.get(&back, &started.cookie("__Host-botforge_signin")).await;
            assert_eq!((done.status, done.location()), (StatusCode::SEE_OTHER, "/"), "{}", done.raw);
            done.cookie("__Host-botforge_session")
        }

        fn requests_to(&self, path: &str) -> Vec<Value> {
            let url = format!("{ISSUER}{path}");
            self.sent.lock().unwrap().iter().filter(|(u, _)| *u == url).map(|(_, b)| b.clone()).collect()
        }

        fn key(&self, owner: &str, name: &str) -> Result<String, String> {
            {
            let store = self.store.lock().unwrap();
            store.key(&store.id_of(owner), name)
        }
        }
    }

    #[tokio::test]
    async fn a_user_signs_in_and_adds_replaces_and_deletes_a_key() {
        let site = Site::start();
        let me = "alice@example.org";
        assert!(site.get("/", "").await.raw.contains("href=\"/signin\""));
        let session = site.sign_in(me, "admin").await;
        let empty = site.get("/", &session).await;
        assert!(empty.raw.contains(me) && empty.raw.contains("No keys yet"), "{}", empty.raw);

        // A pasted value brings a line break along.
        let r = site.post("/keys", &session, "name=anthropic&value=sk-first-0123456789-aaaa%0D%0A").await;
        assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/?done=saved"), "{}", r.raw);
        assert_eq!(site.key(me, "anthropic").unwrap(), "sk-first-0123456789-aaaa");
        let listed = site.get("/?done=saved", &session).await.raw;
        assert!(listed.contains("Key saved") && listed.contains("ends in aaaa"), "{listed}");

        site.post("/keys", &session, "name=anthropic&value=sk-second-0123456789-bbbb").await;
        assert_eq!(site.key(me, "anthropic").unwrap(), "sk-second-0123456789-bbbb");
        let listed = site.get("/", &session).await.raw;
        assert!(listed.contains("ends in bbbb") && !listed.contains("aaaa"), "{listed}");

        let r = site.post("/keys/delete", &session, "name=anthropic").await;
        assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/?done=deleted"), "{}", r.raw);
        assert!(site.key(me, "anthropic").is_err());
        assert!(site.get("/", &session).await.raw.contains("No keys yet"));
    }

    #[tokio::test]
    async fn a_key_value_is_never_shown() {
        let site = Site::start();
        let admin = site.sign_in("alice@example.org", "admin").await;
        let reader = site.sign_in("alice@example.org", "reader").await;
        let good = format!("name=anthropic&value={VALUE}");
        let mut replies = vec![site.post("/keys", &admin, &good).await];
        assert_eq!(replies[0].status, StatusCode::SEE_OTHER);
        for (cookie, form) in [
            (&admin, format!("name=Bad+Name&value={VALUE}")),
            // Pasted into the wrong field.
            (&admin, format!("name={VALUE}&value={VALUE}")),
            (&admin, format!("name=long&value={}", VALUE.repeat(200))),
            (&admin, format!("value={VALUE}")),
            (&admin, format!("{good}&value={VALUE}")),
            (&reader, good.clone()),
            (&String::new(), good.clone()),
        ] {
            let r = site.post("/keys", cookie, &form).await;
            assert!(r.status.is_client_error(), "{form}: {}", r.status);
            replies.push(r);
        }
        replies.push(site.send("POST", "/keys", &admin, None, &good).await);
        replies.push(site.post("/keys/delete", &admin, &format!("name={VALUE}")).await);
        for cookie in [&admin, &reader] {
            let r = site.get("/", cookie).await;
            assert!(r.raw.contains("ends in wxyz"), "{}", r.raw);
            replies.push(r);
        }
        for r in &replies {
            assert!(!r.raw.contains("SECRETVALUE") && !format!("{:?}", r.headers).contains("SECRETVALUE"), "leaked: {}", r.raw);
        }
    }

    #[tokio::test]
    async fn users_see_and_change_only_their_own_keys() {
        let site = Site::start();
        let alice = site.sign_in("alice@example.org", "admin").await;
        let bob = site.sign_in("bob@example.org", "admin").await;
        site.post("/keys", &alice, "name=anthropic&value=sk-alice-0123456789-aaaa").await;

        let page = site.get("/", &bob).await.raw;
        assert!(page.contains("No keys yet") && !page.contains("alice"), "{page}");
        assert_eq!(site.post("/keys/delete", &bob, "name=anthropic").await.status, StatusCode::BAD_REQUEST);
        site.post("/keys", &bob, "name=anthropic&value=sk-bob-0123456789-bbbb").await;
        assert_eq!(site.key("alice@example.org", "anthropic").unwrap(), "sk-alice-0123456789-aaaa");
        assert_eq!(site.key("bob@example.org", "anthropic").unwrap(), "sk-bob-0123456789-bbbb");
    }

    #[tokio::test]
    async fn a_change_from_another_origin_is_refused() {
        let site = Site::start();
        let me = "alice@example.org";
        let session = site.sign_in(me, "admin").await;
        site.post("/keys", &session, &format!("name=anthropic&value={VALUE}")).await;
        for origin in [None, Some("null"), Some("https://evil.test"), Some("http://keys.test"), Some("https://keys.test.evil.test")] {
            for (path, form) in [
                ("/keys", "name=anthropic&value=sk-evil-0123456789-eeee"),
                ("/keys/delete", "name=anthropic"),
                ("/signout", ""),
            ] {
                let r = site.send("POST", path, &session, origin, form).await;
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{path} from {origin:?}");
            }
        }
        assert_eq!(site.key(me, "anthropic").unwrap(), VALUE);
        assert!(site.get("/", &session).await.raw.contains(me), "signed out by another site");
    }

    #[tokio::test]
    async fn a_reader_sees_keys_but_cannot_change_them() {
        let site = Site::start();
        let me = "alice@example.org";
        {
            let store = site.store.lock().unwrap();
            store.add_user("alice", me);
            store.put_key("alice", "anthropic", VALUE).unwrap();
        }
        let reader = site.sign_in(me, "reader").await;
        let page = site.get("/", &reader).await.raw;
        assert!(page.contains("ends in wxyz") && !page.contains("action=\"/keys"), "{page}");
        for (path, form) in [
            ("/keys", "name=anthropic&value=sk-reader-0123456789-rrrr"),
            ("/keys", "name=openai&value=sk-reader-0123456789-rrrr"),
            ("/keys/delete", "name=anthropic"),
        ] {
            assert_eq!(site.post(path, &reader, form).await.status, StatusCode::FORBIDDEN, "{path} {form}");
        }
        assert_eq!(site.key(me, "anthropic").unwrap(), VALUE);
        assert!(site.key(me, "openai").is_err());
    }

    #[tokio::test]
    async fn only_the_browser_that_started_a_sign_in_can_finish_it() {
        let site = Site::start();
        *site.token.lock().unwrap() = site.signer.token("admin");
        let (mine, other) = (site.get("/signin", "").await, site.get("/signin", "").await);
        let (cookie, state) = (mine.cookie("__Host-botforge_signin"), mine.param("state"));
        let iss = percent(ISSUER);
        for (back, cookie) in [
            (answer("c1", &state), ""),
            (answer("c1", &state), other.cookie("__Host-botforge_signin").as_str()),
            (format!("/callback?code=c1&iss={iss}"), cookie.as_str()),
            (answer("c1", ""), cookie.as_str()),
            (answer("c1", &other.param("state")), cookie.as_str()),
            (format!("/callback?code=c1&state={state}"), cookie.as_str()),
            (format!("/callback?code=c1&state={state}&iss=https%3A%2F%2Fevil.test"), cookie.as_str()),
            (format!("/callback?error=access_denied&state={state}&iss={iss}"), cookie.as_str()),
        ] {
            let r = site.get(&back, cookie).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{back} with {cookie:?}");
            assert!(!r.opens_a_session(), "{back} with {cookie:?}");
        }
        assert!(site.requests_to("/token").is_empty(), "a refused answer still spent its code");

        // A token that does not check out opens nothing either.
        *site.token.lock().unwrap() = Signer::new().token("admin");
        let r = site.get(&answer("c1", &state), &cookie).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(!r.opens_a_session());
    }

    #[tokio::test]
    async fn signing_out_ends_the_session_on_the_server() {
        let site = Site::start();
        let me = "alice@example.org";
        let (session, elsewhere) = (site.sign_in(me, "admin").await, site.sign_in(me, "admin").await);
        let r = site.post("/signout", &session, "").await;
        assert_eq!(r.cookie("__Host-botforge_session"), "__Host-botforge_session=");
        // The old cookie, kept by someone, is worth nothing.
        assert!(!site.get("/", &session).await.raw.contains(me));
        let r = site.post("/keys", &session, &format!("name=anthropic&value={VALUE}")).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(site.key(me, "anthropic").is_err());
        assert!(site.get("/", &elsewhere).await.raw.contains(me), "the other browser was signed out too");
    }

    #[tokio::test]
    async fn sign_in_registers_once_and_proves_itself_with_pkce() {
        let store = store();
        let site = Site::start_with(URL, store.clone());
        site.sign_in("alice@example.org", "admin").await;
        let started = site.get("/signin", "").await;
        assert!(started.location().starts_with(&format!("{ISSUER}/authorize?")), "{}", started.location());
        assert_eq!(started.param("response_type"), "code");
        assert_eq!(started.param("client_id"), "client-1");
        assert_eq!(started.param("code_challenge_method"), "S256");
        assert_eq!(started.param("redirect_uri"), "https%3A%2F%2Fkeys.test%2Fcallback");
        let back = answer("c2", &started.param("state"));
        site.get(&back, &started.cookie("__Host-botforge_signin")).await;

        let token = site.requests_to("/token").pop().unwrap();
        let verifier = token["code_verifier"].as_str().unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(sha256(verifier)), started.param("code_challenge"));
        assert!(!started.location().contains(verifier), "the verifier went through the browser's address bar");
        assert_eq!(token["code"], json!("c2"));
        assert_eq!(token["client_id"], json!("client-1"));
        assert_eq!(token["redirect_uri"], json!(format!("{URL}/callback")));
        assert_eq!(token["resource"], json!(format!("{BASE}/mcp")));

        let registered = site.requests_to("/register");
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0]["redirect_uris"], json!([format!("{URL}/callback")]));
        // Nor again after a restart, but an address of its own needs its own.
        let restarted = Site::start_with(URL, store.clone());
        restarted.sign_in("alice@example.org", "admin").await;
        assert!(restarted.requests_to("/register").is_empty());
        let moved = Site::start_with("https://moved.test", store);
        moved.get("/signin", "").await;
        assert_eq!(moved.requests_to("/register").len(), 1);
    }

    #[tokio::test]
    async fn cookies_and_pages_are_locked_down() {
        let site = Site::start();
        *site.token.lock().unwrap() = site.signer.token("admin");
        let started = site.get("/signin", "").await;
        let back = answer("c1", &started.param("state"));
        let done = site.get(&back, &started.cookie("__Host-botforge_signin")).await;
        assert!(done.opens_a_session());
        for cookie in started.set_cookies().into_iter().chain(done.set_cookies()) {
            assert!(cookie.starts_with("__Host-"), "{cookie}");
            let attributes: Vec<&str> = cookie.split("; ").skip(1).collect();
            for want in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
                assert!(attributes.contains(&want), "{want} missing: {cookie}");
            }
        }

        let session = done.cookie("__Host-botforge_session");
        let refused = site.send("POST", "/keys", &session, None, "").await;
        for r in [site.get("/", "").await, site.get("/", &session).await, started, done, refused] {
            let header = |name: &str| r.headers.get(name).map_or("", |v| v.to_str().unwrap());
            let csp = header("content-security-policy");
            for want in ["default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"] {
                assert!(csp.contains(want), "{want} missing: {csp}");
            }
            assert_eq!(header("cache-control"), "no-store");
            assert_eq!(header("x-content-type-options"), "nosniff");
            assert_eq!(header("referrer-policy"), "same-origin");
        }
    }
}
