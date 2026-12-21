//! Who may call what. botforge signs nobody in: it trusts access tokens from
//! one sign-in server (OAuth 2.1, checked offline with `auth::check`), and the
//! token's role decides which tools the caller may use.

use auth::check::{self, Verifier};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Reader,
    Admin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub email: String,
    pub role: Role,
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
    /// header at all, so the client is told where to sign in.
    pub fn caller(&self, authorization: Option<&str>) -> Result<Option<Caller>, String> {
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
        // The email is the owner of everything the user builds, so the same
        // address always maps to the same space.
        let email = claims.email.trim().to_lowercase();
        if email.is_empty() {
            return Err("the token names no user".into());
        }
        Ok(Some(Caller { email, role }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{BASE, Signer};

    #[test]
    fn roles_come_from_the_token() {
        let s = Signer::new();
        let auth = s.auth();
        let admin = auth.caller(Some(&format!("Bearer {}", s.token("admin")))).unwrap().unwrap();
        assert_eq!(admin, Caller { email: "admin@example.org".into(), role: Role::Admin });
        let reader = auth.caller(Some(&format!("Bearer {}", s.token("reader")))).unwrap().unwrap();
        assert_eq!(reader.role, Role::Reader);
        assert!(Role::Admin > Role::Reader);
        let err = auth.caller(Some(&format!("Bearer {}", s.token("Admin")))).unwrap_err();
        assert!(err.contains("unknown role"), "{err}");
    }

    #[test]
    fn audience_is_the_mcp_endpoint() {
        let s = Signer::new();
        let auth = s.auth();
        assert_eq!(auth.resource, format!("{BASE}/mcp"));
        assert!(auth.caller(Some(&format!("Bearer {}", s.token_for(&format!("{BASE}/mcp/"), "admin")))).is_ok());
        assert!(auth.caller(Some(&format!("Bearer {}", s.token_for(BASE, "admin")))).is_err());
    }

    #[test]
    fn without_an_issuer_every_token_is_refused() {
        let s = Signer::new();
        let auth = Auth::new(BASE, None, |_, _| unreachable!());
        let err = auth.caller(Some(&format!("Bearer {}", s.token("admin")))).unwrap_err();
        assert!(err.contains("not configured"), "{err}");
        assert_eq!(auth.caller(None), Ok(None));
    }
}
