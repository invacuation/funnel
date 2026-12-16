//! Encryption of upstream API keys at rest, and random bytes.

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};

pub const MASTER_KEY_ENV: &str = "FUNNEL_MASTER_KEY";
const NONCE_LEN: usize = 12;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS random source unavailable");
    buf
}

pub struct Cipher(ChaCha20Poly1305);

impl Cipher {
    /// `hex_key` is 64 hex characters (32 bytes).
    pub fn from_hex(hex_key: &str) -> Result<Self> {
        let bytes = hex::decode(hex_key.trim()).context("master key is not valid hex")?;
        if bytes.len() != 32 {
            bail!("master key must be 32 bytes (64 hex characters)");
        }
        Ok(Self(
            ChaCha20Poly1305::new_from_slice(&bytes).map_err(|_| anyhow!("bad master key"))?,
        ))
    }

    pub fn from_env() -> Result<Self> {
        let key = std::env::var(MASTER_KEY_ENV).with_context(|| {
            format!("{MASTER_KEY_ENV} is not set; generate one with `funnel master-key`")
        })?;
        Self::from_hex(&key)
    }

    /// Returns `nonce || ciphertext`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = random_bytes::<NONCE_LEN>();
        let ct = self
            .0
            .encrypt(&Nonce::from(nonce), plaintext)
            .map_err(|_| anyhow!("encryption failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < NONCE_LEN {
            bail!("ciphertext too short");
        }
        let (nonce, ct) = data.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        self.0
            .decrypt(&Nonce::from(nonce), ct)
            .map_err(|_| anyhow!("decryption failed: wrong {MASTER_KEY_ENV}?"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_key() {
        let a = Cipher::from_hex(&hex::encode(random_bytes::<32>())).unwrap();
        let b = Cipher::from_hex(&hex::encode(random_bytes::<32>())).unwrap();
        let ct = a.encrypt(b"sk-or-secret").unwrap();
        assert_eq!(a.decrypt(&ct).unwrap(), b"sk-or-secret");
        assert!(b.decrypt(&ct).is_err());
    }
}
