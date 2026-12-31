//! Encryption of the API keys users store. One master key (32 random bytes,
//! `BOTFORGE_MASTER_KEY` as hex) seals every key with ChaCha20-Poly1305,
//! bound to its owner and name, so a copy of the database alone gives no key
//! away and a sealed key cannot be moved to another user or name.
//!
//! Rotation: put the new key in `BOTFORGE_MASTER_KEY` and the old one in
//! `BOTFORGE_MASTER_KEY_PREVIOUS`, and restart. Keys still open with either,
//! and at start every key sealed with the old one is sealed again with the
//! new one (`Store::rotate`). Then remove the previous key.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

pub struct Vault {
    key: LessSafeKey,
    previous: Option<LessSafeKey>,
    rng: SystemRandom,
}

impl Vault {
    /// The master key from `BOTFORGE_MASTER_KEY`; `Ok(None)` when it is not set.
    pub fn from_env() -> Result<Option<Self>, String> {
        let var = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(current) = var("BOTFORGE_MASTER_KEY") else {
            return Ok(None);
        };
        let vault = Self::from_hex(&current)?;
        match var("BOTFORGE_MASTER_KEY_PREVIOUS") {
            Some(previous) => vault.with_previous(&previous).map(Some),
            None => Ok(Some(vault)),
        }
    }

    /// Also open keys sealed with `hex`, the master key being rotated out.
    pub fn with_previous(mut self, hex: &str) -> Result<Self, String> {
        self.previous = Some(parse_key(hex)?);
        Ok(self)
    }

    pub fn has_previous(&self) -> bool {
        self.previous.is_some()
    }

    pub fn from_hex(hex: &str) -> Result<Self, String> {
        Ok(Self { key: parse_key(hex)?, previous: None, rng: SystemRandom::new() })
    }

    /// Nonce followed by the sealed key.
    pub fn seal(&self, owner: &str, name: &str, plain: &str) -> Result<Vec<u8>, String> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| "no randomness")?;
        let mut data = plain.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad(owner, name), &mut data)
            .map_err(|_| "cannot encrypt")?;
        Ok([nonce.as_slice(), &data].concat())
    }

    /// Open with the current master key, or with the previous one during a
    /// rotation. The model calls read keys back with this; nothing on the MCP
    /// side does.
    pub fn open(&self, owner: &str, name: &str, sealed: &[u8]) -> Result<String, String> {
        self.open_current(owner, name, sealed).or_else(|e| match &self.previous {
            Some(previous) => open_with(previous, owner, name, sealed),
            None => Err(e),
        })
    }

    pub fn open_current(&self, owner: &str, name: &str, sealed: &[u8]) -> Result<String, String> {
        open_with(&self.key, owner, name, sealed)
    }
}

fn parse_key(hex: &str) -> Result<LessSafeKey, String> {
    let bytes = decode_hex(hex)
        .filter(|b| b.len() == 32)
        .ok_or("a master key must be 64 hex characters (32 bytes)")?;
    let key = UnboundKey::new(&CHACHA20_POLY1305, &bytes).map_err(|_| "invalid master key")?;
    Ok(LessSafeKey::new(key))
}

fn open_with(key: &LessSafeKey, owner: &str, name: &str, sealed: &[u8]) -> Result<String, String> {
    if sealed.len() < NONCE_LEN {
        return Err("stored key is damaged".into());
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| "stored key is damaged")?;
    let mut data = rest.to_vec();
    let plain = key
        .open_in_place(nonce, aad(owner, name), &mut data)
        .map_err(|_| "stored key cannot be decrypted with this master key")?;
    String::from_utf8(plain.to_vec()).map_err(|_| "stored key is damaged".into())
}

fn aad(owner: &str, name: &str) -> Aad<Vec<u8>> {
    Aad::from(format!("{owner}\0{name}").into_bytes())
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(byte: &str) -> Vault {
        Vault::from_hex(&byte.repeat(32)).unwrap()
    }

    #[test]
    fn seal_and_open_round_trip() {
        let v = vault("ab");
        let sealed = v.seal("alice@example.org", "anthropic", "sk-ünïcode-1234").unwrap();
        assert!(!String::from_utf8_lossy(&sealed).contains("sk-"));
        assert_eq!(v.open("alice@example.org", "anthropic", &sealed).unwrap(), "sk-ünïcode-1234");
    }

    #[test]
    fn sealing_twice_gives_different_bytes() {
        let v = vault("ab");
        assert_ne!(v.seal("a", "k", "same").unwrap(), v.seal("a", "k", "same").unwrap());
    }

    #[test]
    fn a_key_is_bound_to_its_owner_and_name() {
        let v = vault("ab");
        let sealed = v.seal("alice@example.org", "anthropic", "sk-1234").unwrap();
        assert!(v.open("bob@example.org", "anthropic", &sealed).is_err());
        assert!(v.open("alice@example.org", "openai", &sealed).is_err());
        // The separator keeps owner and name from being shifted into each other.
        let sealed = v.seal("a", "bc", "x").unwrap();
        assert!(v.open("ab", "c", &sealed).is_err());
    }

    #[test]
    fn a_wrong_master_key_or_damaged_blob_fails_to_open() {
        let sealed = vault("ab").seal("a", "k", "sk-1234").unwrap();
        let err = vault("cd").open("a", "k", &sealed).unwrap_err();
        assert!(err.contains("master key"), "{err}");
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(vault("ab").open("a", "k", &flipped).is_err());
        assert!(vault("ab").open("a", "k", &sealed[..5]).is_err());
        assert!(vault("ab").open("a", "k", &sealed[..NONCE_LEN]).is_err());
    }

    #[test]
    fn master_key_must_be_64_hex_characters() {
        assert!(Vault::from_hex(&"ab".repeat(32)).is_ok());
        assert!(Vault::from_hex(&"AB".repeat(32)).is_ok());
        for bad in ["".to_string(), "ab".repeat(31), "ab".repeat(33), "zz".repeat(32), format!("{}a", "ab".repeat(31))] {
            assert!(Vault::from_hex(&bad).is_err(), "{bad:?} accepted");
        }
        // Multi-byte characters must not panic the decoder.
        assert!(Vault::from_hex(&format!("é{}", "a".repeat(62))).is_err());
    }
}
