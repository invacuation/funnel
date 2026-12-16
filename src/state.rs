//! The in-memory snapshot the request path reads. Swapped atomically when the
//! database changes, so requests never take a lock or touch SQLite.

use crate::{crypto::Cipher, db::Db};
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use reqwest::header::HeaderValue;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};

pub const KEY_PREFIX: &str = "fnl_";

pub type KeyHash = [u8; 32];

pub fn hash_key(key: &[u8]) -> KeyHash {
    Sha256::digest(key).into()
}

/// Returns `(full key, display prefix)`. The full key is never stored.
pub fn generate_key() -> (String, String) {
    let key = format!(
        "{KEY_PREFIX}{}",
        hex::encode(crate::crypto::random_bytes::<24>())
    );
    let prefix = key[..KEY_PREFIX.len() + 8].to_string();
    (key, prefix)
}

pub struct KeyInfo {
    pub id: i64,
}

pub struct Upstream {
    /// No trailing slash, e.g. `https://openrouter.ai/api/v1`.
    pub base_url: String,
    /// Precomputed `Bearer <upstream key>`.
    pub auth: HeaderValue,
}

impl Upstream {
    pub fn new(base_url: &str, api_key: &str) -> Result<Self> {
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", api_key.trim()))
            .context("upstream API key contains invalid characters")?;
        auth.set_sensitive(true);
        Ok(Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            auth,
        })
    }
}

#[derive(Default)]
pub struct Snapshot {
    pub keys: HashMap<KeyHash, KeyInfo>,
    pub upstreams: HashMap<String, Arc<Upstream>>,
    pub default: Option<Arc<Upstream>>,
}

impl Snapshot {
    pub fn load(db: &Db, cipher: &Cipher) -> Result<Self> {
        let mut snap = Snapshot::default();
        for row in db.list_upstreams()? {
            let key = cipher
                .decrypt(&row.api_key_enc)
                .with_context(|| format!("upstream '{}'", row.name))?;
            let up = Arc::new(Upstream::new(&row.base_url, &String::from_utf8(key)?)?);
            if row.is_default {
                snap.default = Some(up.clone());
            }
            snap.upstreams.insert(row.name, up);
        }
        for row in db.list_keys()? {
            if row.revoked_at.is_some() {
                continue;
            }
            if let Ok(hash) = KeyHash::try_from(row.hash.as_slice()) {
                snap.keys.insert(hash, KeyInfo { id: row.id });
            }
        }
        Ok(snap)
    }
}

pub type Shared = Arc<ArcSwap<Snapshot>>;

/// Loads the snapshot and keeps it fresh on a background thread, so changes
/// made by the CLI (a separate process) reach a running server within about
/// a second.
pub fn load_and_watch(db_path: &str, cipher: Cipher) -> Result<Shared> {
    let db = Db::open(db_path)?;
    let mut version = db.data_version()?;
    let shared: Shared = Arc::new(ArcSwap::from_pointee(Snapshot::load(&db, &cipher)?));
    let out = shared.clone();
    std::thread::Builder::new()
        .name("funnel-reload".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                match db.data_version() {
                    Ok(v) if v == version => {}
                    Ok(v) => match Snapshot::load(&db, &cipher) {
                        Ok(snap) => {
                            shared.store(Arc::new(snap));
                            version = v;
                        }
                        Err(e) => eprintln!("funnel: reload failed, keeping old state: {e:#}"),
                    },
                    Err(e) => eprintln!("funnel: reload check failed: {e:#}"),
                }
            }
        })?;
    Ok(out)
}
