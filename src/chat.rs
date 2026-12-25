//! Public chats: a WebSocket per bot, for the site its owner puts it on. Only
//! bots that accept anonymous visitors have one; any other id looks unknown.
//!
//! Its address is `/bot/<id>/ws`: the bot first, then the channel, so that
//! other channels can stand beside it. The path does not say whose bot it is.
//!
//! The page sends `{"text": "..."}` and gets `{"author": "<bot>", "text": "..."}`,
//! or `{"error": "..."}` for a message it should not have sent. Messages are
//! answered one after another.
//!
//! A visitor is known only by a session id, and whoever has it can continue that
//! conversation, so it is long and random. A page on another site keeps one
//! itself and passes it as `?session=`, since browsers block cookies between
//! unrelated sites. Without it, a cookie holds one made here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::time::{Interval, MissedTickBehavior, interval};

use crate::ops::{self, PublicBot};
use crate::store::Store;
use crate::web::random_token;

const COOKIE: &str = "botforge_visitor";
const COOKIE_MAX_AGE: u32 = 365 * 24 * 3600;
/// Shorter session ids could be guessed.
const MIN_SESSION: usize = 32;
/// Visitors must not take the whole server from signed-in users: at most this
/// many open chats, and this many answers at a time; further ones wait.
const MAX_OPEN: usize = 200;
const MAX_ANSWERING: usize = 16;
/// Keeps proxies from closing a quiet chat, and finds visitors who are gone:
/// their browser answers every ping by itself.
const PING: Duration = Duration::from_secs(30);
const MISSED_PINGS: u32 = 3;

const SORRY: &str = "Sorry, I can't answer right now. Please try again later.";

#[derive(Clone)]
struct Chats {
    store: Arc<Mutex<Store>>,
    open: Arc<Semaphore>,
    answering: Arc<Semaphore>,
}

pub fn app(store: Arc<Mutex<Store>>) -> Router {
    let chats =
        Chats { store, open: Arc::new(Semaphore::new(MAX_OPEN)), answering: Arc::new(Semaphore::new(MAX_ANSWERING)) };
    Router::new().route("/bot/{id}/ws", get(connect)).with_state(chats)
}

#[derive(Deserialize)]
struct Params {
    session: Option<String>,
}

async fn connect(
    State(chats): State<Chats>,
    Path(id): Path<String>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if ops::public_bot(&chats.store, &id).is_none() {
        return (StatusCode::NOT_FOUND, "no such chat").into_response();
    }
    let (session, new_cookie) = match params.session {
        Some(s) if valid_session(&s) => (s, false),
        Some(_) => {
            let message = format!("session must be {MIN_SESSION} to 64 letters, digits, - or _, chosen at random");
            return (StatusCode::BAD_REQUEST, message).into_response();
        }
        None => match cookie(&headers) {
            Some(s) => (s, false),
            None => match random_token() {
                Ok(s) => (s, true),
                Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            },
        },
    };
    let Ok(place) = chats.open.clone().try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "too many chats are open").into_response();
    };
    let set_cookie = new_cookie.then(|| {
        format!("{COOKIE}={session}; Path=/; Max-Age={COOKIE_MAX_AGE}; HttpOnly; Secure; SameSite=Lax")
    });
    // JSON may write one character as six bytes.
    let mut response = upgrade.max_message_size(6 * ops::MAX_MESSAGE + 100).on_upgrade(move |socket| async move {
        // An error here means that the visitor is gone.
        let _ = talk(socket, &chats, &id, &session).await;
        drop(place);
    });
    if let Some(value) = set_cookie.and_then(|c| c.parse().ok()) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn valid_session(s: &str) -> bool {
    s.len() >= MIN_SESSION && ops::valid_conversation(s)
}

fn cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == COOKIE && valid_session(value))
        .map(|(_, value)| value.to_string())
}

async fn talk(mut socket: WebSocket, chats: &Chats, id: &str, session: &str) -> Result<(), axum::Error> {
    let mut pings = interval(PING);
    pings.set_missed_tick_behavior(MissedTickBehavior::Delay);
    if let Some(bot) = ops::public_bot(&chats.store, id)
        && let Some(greeting) = bot.greeting(&chats.store, session)
    {
        send(&mut socket, says(&bot, &greeting)).await?;
    }
    while let Some(text) = next_text(&mut socket, &mut pings).await? {
        let packet: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let message = match packet["text"].as_str() {
            Some(m) if m.trim().is_empty() => continue,
            Some(m) if m.len() <= ops::MAX_MESSAGE => m.to_string(),
            Some(_) => {
                send(&mut socket, json!({ "error": "the message is too long" })).await?;
                continue;
            }
            None => {
                send(&mut socket, json!({ "error": "expected {\"text\": \"...\"}" })).await?;
                continue;
            }
        };
        // Asked again for every message: the owner may have closed the bot.
        let Some(bot) = ops::public_bot(&chats.store, id) else {
            break;
        };
        let reply = answer(&mut socket, &mut pings, chats, bot, session, message).await?;
        send(&mut socket, reply).await?;
    }
    socket.send(Message::Close(None)).await
}

/// The next text the visitor sends; `None` when they leave or are gone.
async fn next_text(socket: &mut WebSocket, pings: &mut Interval) -> Result<Option<String>, axum::Error> {
    let mut unanswered = 0;
    loop {
        tokio::select! {
            received = socket.recv() => match received {
                None | Some(Ok(Message::Close(_))) => return Ok(None),
                Some(Ok(Message::Text(text))) => return Ok(Some(text.to_string())),
                Some(Ok(_)) => unanswered = 0,
                Some(Err(e)) => return Err(e),
            },
            _ = pings.tick() => {
                if unanswered == MISSED_PINGS {
                    return Ok(None);
                }
                unanswered += 1;
                socket.send(Message::Ping(Default::default())).await?;
            }
        }
    }
}

/// Let the bot think on the blocking pool, with pings meanwhile.
async fn answer(
    socket: &mut WebSocket,
    pings: &mut Interval,
    chats: &Chats,
    bot: PublicBot,
    session: &str,
    message: String,
) -> Result<Value, axum::Error> {
    let (store, answering, session) = (chats.store.clone(), chats.answering.clone(), session.to_string());
    let mut thinking = std::pin::pin!(async move {
        let turn = answering.acquire_owned().await;
        tokio::task::spawn_blocking(move || {
            // Held until the answer is there, even if the visitor leaves.
            let _turn = turn;
            let text = bot.answer(&store, &session, &message);
            says(&bot, text.as_deref().unwrap_or(SORRY))
        })
        .await
        .unwrap_or_else(|_| json!({ "error": SORRY }))
    });
    loop {
        tokio::select! {
            reply = &mut thinking => return Ok(reply),
            _ = pings.tick() => socket.send(Message::Ping(Default::default())).await?,
        }
    }
}

fn says(bot: &PublicBot, text: &str) -> Value {
    json!({ "author": bot.name, "text": text })
}

async fn send(socket: &mut WebSocket, packet: Value) -> Result<(), axum::Error> {
    socket.send(Message::Text(packet.to_string().into())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Caller, Role};
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::{Error, Message as Frame, client::IntoClientRequest};
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

    const SESSION: &str = "0123456789abcdef0123456789abcdef";

    type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

    struct Site {
        store: Arc<Mutex<Store>>,
        address: String,
        id: String,
    }

    impl Site {
        /// A server with one bot. It has no model, so it can only apologise.
        async fn start() -> Self {
            let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("ws://{}", listener.local_addr().unwrap());
            let app = app(store.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut site = Self { store, address, id: String::new() };
            site.owner("create_bot", json!({ "name": "host" }));
            site.id = site.owner("list_bots", json!({}))["bots"][0]["id"].as_str().unwrap().into();
            site
        }

        fn owner(&self, op: &str, args: Value) -> Value {
            let caller = Caller { email: "owner@example.org".into(), role: Role::Admin };
            ops::call(op, args.as_object().unwrap(), &caller, &self.store).unwrap()
        }

        fn open(&self, anonymous: bool) {
            self.owner("set_access", json!({ "bot": "host", "anonymous": anonymous }));
        }

        /// Connect; the socket and the cookie that came with it, or the status.
        async fn visit(&self, id: &str, query: &str, cookie: Option<&str>) -> Result<(Client, Option<String>), u16> {
            let mut request = format!("{}/bot/{id}/ws{query}", self.address).into_client_request().unwrap();
            if let Some(c) = cookie {
                request.headers_mut().insert("cookie", c.parse().unwrap());
            }
            match connect_async(request).await {
                Ok((client, response)) => {
                    let set = response.headers().get("set-cookie").map(|v| v.to_str().unwrap().to_string());
                    Ok((client, set))
                }
                Err(Error::Http(response)) => Err(response.status().as_u16()),
                Err(e) => panic!("{e}"),
            }
        }
    }

    async fn say(client: &mut Client, packet: &str) {
        client.send(Frame::text(packet)).await.unwrap();
    }

    /// The next packet, or `None` once the server has closed the chat.
    async fn hear(client: &mut Client) -> Option<Value> {
        loop {
            match client.next().await? {
                Ok(Frame::Text(text)) => return Some(serde_json::from_str(&text).unwrap()),
                Ok(Frame::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    #[tokio::test]
    async fn only_a_bot_open_to_visitors_has_a_chat() {
        let site = Site::start().await;
        site.owner("set_access", json!({ "bot": "host", "signed_in": "anyone" }));
        assert_eq!(site.visit(&site.id, "", None).await.err(), Some(404));
        assert_eq!(site.visit("b-0000000000000000", "", None).await.err(), Some(404));
        site.open(true);
        assert_eq!(site.visit("host", "", None).await.err(), Some(404));
        let (mut client, _) = site.visit(&site.id, "", None).await.unwrap();
        // Closing the bot ends the chats that are open.
        site.open(false);
        say(&mut client, r#"{"text":"hi"}"#).await;
        assert_eq!(hear(&mut client).await, None);
    }

    #[tokio::test]
    async fn a_visitor_is_greeted_and_told_nothing_about_a_failure() {
        let site = Site::start().await;
        site.open(true);
        site.owner("set_greeting", json!({ "bot": "host", "greeting": "Welcome!" }));
        let (mut client, _) = site.visit(&site.id, "", None).await.unwrap();
        assert_eq!(hear(&mut client).await, Some(json!({ "author": "host", "text": "Welcome!" })));
        say(&mut client, "nonsense").await;
        assert!(hear(&mut client).await.unwrap()["error"].is_string());
        say(&mut client, r#"{"text":"hi"}"#).await;
        assert_eq!(hear(&mut client).await, Some(json!({ "author": "host", "text": SORRY })));
        let log = &site.owner("activity", json!({ "bot": "host", "limit": 1 }))["activity"][0];
        assert_eq!((&log["caller"], &log["op"], &log["ok"]), (&json!("visitor"), &json!("chat"), &json!(false)));
        assert!(log["detail"].as_str().unwrap().contains("no model"), "{log}");
    }

    #[tokio::test]
    async fn a_session_comes_from_the_page_or_from_a_cookie() {
        let site = Site::start().await;
        site.open(true);
        site.owner("set_greeting", json!({ "bot": "host", "greeting": "Welcome!" }));
        let bot = ops::public_bot(&site.store, &site.id).unwrap();
        let (_, set) = site.visit(&site.id, "", None).await.unwrap();
        let cookie = set.unwrap().split(';').next().unwrap().to_string();
        let made = cookie.split_once('=').unwrap().1.to_string();
        assert!(valid_session(&made));
        // Known visitors get no second cookie, and no greeting once they talked.
        for (session, query, sent) in [
            (made.as_str(), String::new(), Some(cookie.as_str())),
            (SESSION, format!("?session={SESSION}"), None),
        ] {
            assert!(bot.greeting(&site.store, session).is_some());
            site.store.lock().unwrap().remember(bot.talk(session), "hi", "hello").unwrap();
            let (mut client, set) = site.visit(&site.id, &query, sent).await.unwrap();
            assert_eq!(set, None);
            say(&mut client, r#"{"text":"hi"}"#).await;
            assert_eq!(hear(&mut client).await.unwrap()["text"], json!(SORRY));
        }
        // An id that could be guessed is refused.
        assert_eq!(site.visit(&site.id, "?session=anna", None).await.err(), Some(400));
    }
}
