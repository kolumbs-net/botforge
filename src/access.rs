//! Who may call what. botforge signs nobody in: it trusts access tokens from
//! one sign-in server (OAuth 2.1, checked offline with `auth::check`), and the
//! token's role decides which tools the caller may use.

use std::sync::{Arc, Mutex};

use auth::check::{self, Verifier};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::store::Store;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Reader,
    Admin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Who they are, whatever their email: a UUID from the sign-in server.
    /// What they build belongs to this id.
    pub id: String,
    /// Their main email: how people know them.
    pub email: String,
    /// All their emails, the main one too: a bot shared with any is shared with them.
    pub emails: Vec<String>,
    pub role: Role,
}

#[cfg(test)]
impl Caller {
    /// Someone for a test that does not sign in.
    pub fn named(email: &str, role: Role) -> Self {
        Self { id: Self::id_for(email), email: email.into(), emails: vec![email.into()], role }
    }

    pub fn id_for(email: &str) -> String {
        email.trim().to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "-")
    }
}

pub struct Auth {
    verifier: Option<Verifier>,
    /// The MCP endpoint's public URL: the tokens' audience.
    pub resource: String,
    pub metadata_url: String,
    pub issuer: Option<String>,
}

impl Auth {
    /// `BOTFORGE_AUTH_ISSUER` names the sign-in server; without it every call
    /// is refused. `BOTFORGE_PUBLIC_URL` is botforge's base URL as clients see
    /// it (behind the proxy).
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let base = var("BOTFORGE_PUBLIC_URL")
            .unwrap_or_else(|| "http://localhost:9700".into())
            .trim_end_matches('/')
            .to_string();
        let issuer = var("BOTFORGE_AUTH_ISSUER").map(|i| i.trim_end_matches('/').to_string());
        Self::new(&base, issuer, Verifier::fetching)
    }

    pub fn new(
        base: &str,
        issuer: Option<String>,
        make: impl FnOnce(&str, &str) -> Verifier,
    ) -> Self {
        let resource = format!("{base}/mcp");
        Self {
            verifier: issuer.as_deref().map(|i| make(i, &resource)),
            metadata_url: format!("{base}/.well-known/oauth-protected-resource"),
            resource,
            issuer,
        }
    }

    /// The caller behind an `Authorization` header value. `Ok(None)` means no
    /// header at all, so the client is told where to sign in. The store
    /// learns who has signed in.
    pub fn caller(&self, authorization: Option<&str>, store: &Mutex<Store>) -> Result<Option<Caller>, String> {
        let Some(header) = authorization else {
            return Ok(None);
        };
        let token = check::bearer(header).ok_or("expected a Bearer token")?;
        let verifier = self
            .verifier
            .as_ref()
            .ok_or("sign-in is not configured on this server")?;
        let claims = verifier
            .verify(token, chrono::Utc::now().timestamp())
            .map_err(|e| e.to_string())?;
        let role = match claims.role.as_str() {
            "admin" => Role::Admin,
            "reader" => Role::Reader,
            other => return Err(format!("unknown role {other}")),
        };
        // Tokens from before users had a UUID list no emails; their `sub` is
        // only a number.
        let tidy = |email: &String| email.trim().to_lowercase();
        let emails: Vec<String> = claims.emails.iter().map(tidy).filter(|e| !e.is_empty()).collect();
        let Some(email) = emails.first().cloned().filter(|_| !claims.sub.is_empty()) else {
            return Err("the token does not say who the user is; sign in again".into());
        };
        store.lock().unwrap_or_else(|e| e.into_inner()).signed_in(&claims.sub, &emails)?;
        Ok(Some(Caller { id: claims.sub, email, emails, role }))
    }

    pub fn metadata(&self) -> Value {
        let issuer = self.issuer.as_deref().unwrap_or("");
        serde_json::from_str(&check::resource_metadata(&self.resource, issuer, "botforge"))
            .unwrap_or(Value::Null)
    }

    pub fn www_authenticate(&self, error: Option<&str>) -> String {
        check::www_authenticate(&self.metadata_url, error)
    }
}

/// Sign-in layer in front of the MCP endpoint: without a token the client is
/// told where to sign in (401 + `WWW-Authenticate`); with a valid one the
/// caller travels on the request to the MCP handler.
pub async fn require_caller(State((auth, store)): State<(Arc<Auth>, Arc<Mutex<Store>>)>, mut req: Request, next: Next) -> Response {
    let header_value = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Verifying may fetch the sign-in server's keys, a blocking call.
    let checker = auth.clone();
    let checked = tokio::task::spawn_blocking(move || checker.caller(header_value.as_deref(), &store))
        .await
        .unwrap_or_else(|e| Err(format!("sign-in check failed: {e}")));
    match checked {
        Ok(Some(caller)) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Ok(None) => unauthorized(&auth, None, "sign-in required"),
        Err(e) => unauthorized(&auth, Some("invalid_token"), &e),
    }
}

fn unauthorized(auth: &Auth, error: Option<&str>, message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, auth.www_authenticate(error))],
        axum::Json(json!({ "error": message })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{BASE, Signer};

    fn store() -> Mutex<Store> {
        Mutex::new(Store::open(":memory:").unwrap())
    }

    #[test]
    fn roles_come_from_the_token() {
        let s = Signer::new();
        let auth = s.auth();
        let admin = auth.caller(Some(&format!("Bearer {}", s.token("admin"))), &store()).unwrap().unwrap();
        assert_eq!((admin.email.as_str(), admin.role), ("admin@example.org", Role::Admin));
        let reader = auth.caller(Some(&format!("Bearer {}", s.token("reader"))), &store()).unwrap().unwrap();
        assert_eq!(reader.role, Role::Reader);
        assert!(Role::Admin > Role::Reader);
        let err = auth.caller(Some(&format!("Bearer {}", s.token("Admin"))), &store()).unwrap_err();
        assert!(err.contains("unknown role"), "{err}");
    }

    #[test]
    fn audience_is_the_mcp_endpoint() {
        let s = Signer::new();
        let auth = s.auth();
        assert_eq!(auth.resource, format!("{BASE}/mcp"));
        assert!(auth.caller(Some(&format!("Bearer {}", s.token_for(&format!("{BASE}/mcp/"), "admin"))), &store()).is_ok());
        assert!(auth.caller(Some(&format!("Bearer {}", s.token_for(BASE, "admin"))), &store()).is_err());
    }

    #[test]
    fn who_someone_is_comes_from_the_id_not_the_email() {
        let s = Signer::new();
        let (auth, store) = (s.auth(), store());
        let caller = |sub: &str, emails: Value| {
            auth.caller(Some(&format!("Bearer {}", s.sign(sub, "new@example.org", emails, "admin"))), &store)
        };
        store.lock().unwrap().create_bot("anna@example.org", "helper", "").unwrap();
        // The bot she made while things belonged to emails is hers.
        let anna = caller("uuid-1", json!(["Anna@example.org", "new@example.org"])).unwrap().unwrap();
        assert_eq!((anna.id.as_str(), anna.email.as_str()), ("uuid-1", "anna@example.org"));
        assert_eq!(store.lock().unwrap().bots(&anna.id).unwrap().len(), 1);
        let later = caller("uuid-2", json!(["anna@example.org"])).unwrap().unwrap();
        assert!(store.lock().unwrap().bots(&later.id).unwrap().is_empty());
        // From before the sign-in server gave ids: only a number, no list.
        assert!(caller("1", json!([])).unwrap_err().contains("sign in again"));
    }

    #[test]
    fn without_an_issuer_every_token_is_refused() {
        let s = Signer::new();
        let auth = Auth::new(BASE, None, |_, _| unreachable!());
        let err = auth.caller(Some(&format!("Bearer {}", s.token("admin"))), &store()).unwrap_err();
        assert!(err.contains("not configured"), "{err}");
        assert_eq!(auth.caller(None, &store()), Ok(None));
    }
}
