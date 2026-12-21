//! Encryption of the API keys users store. One master key (32 random bytes,
//! `BOTFORGE_MASTER_KEY` as hex) seals every key with ChaCha20-Poly1305,
//! bound to its owner and name, so a copy of the database alone gives no key
//! away and a sealed key cannot be moved to another user or name.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

pub struct Vault {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl Vault {
    /// The master key from `BOTFORGE_MASTER_KEY`; `Ok(None)` when it is not set.
    pub fn from_env() -> Result<Option<Self>, String> {
        match std::env::var("BOTFORGE_MASTER_KEY") {
            Ok(hex) if !hex.trim().is_empty() => Self::from_hex(hex.trim()).map(Some),
            _ => Ok(None),
        }
    }

    pub fn from_hex(hex: &str) -> Result<Self, String> {
        let bytes = decode_hex(hex).ok_or("BOTFORGE_MASTER_KEY must be 64 hex characters (32 bytes)")?;
        if bytes.len() != 32 {
            return Err("BOTFORGE_MASTER_KEY must be 64 hex characters (32 bytes)".into());
        }
        let key = UnboundKey::new(&CHACHA20_POLY1305, &bytes).map_err(|_| "invalid master key")?;
        Ok(Self { key: LessSafeKey::new(key), rng: SystemRandom::new() })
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

    /// The model calls read keys back with this; nothing on the MCP side does.
    #[allow(dead_code)]
    pub fn open(&self, owner: &str, name: &str, sealed: &[u8]) -> Result<String, String> {
        if sealed.len() < NONCE_LEN {
            return Err("stored key is damaged".into());
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| "stored key is damaged")?;
        let mut data = rest.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, aad(owner, name), &mut data)
            .map_err(|_| "stored key cannot be decrypted with this master key")?;
        String::from_utf8(plain.to_vec()).map_err(|_| "stored key is damaged".into())
    }
}

fn aad(owner: &str, name: &str) -> Aad<Vec<u8>> {
    Aad::from(format!("{owner}\0{name}").into_bytes())
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
