//! SQLite storage. Never used on the request path: the server reads it into
//! an in-memory snapshot (see `state`).

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Db {
    conn: Connection,
}

pub struct UpstreamRow {
    pub name: String,
    pub base_url: String,
    pub api_key_enc: Vec<u8>,
    pub is_default: bool,
}

pub struct KeyRow {
    pub id: i64,
    pub name: String,
    pub hash: Vec<u8>,
    pub prefix: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Db {
    pub fn open(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS upstreams (
                name        TEXT PRIMARY KEY,
                base_url    TEXT NOT NULL,
                api_key_enc BLOB NOT NULL,
                is_default  INTEGER NOT NULL DEFAULT 0,
                created_at  INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS keys (
                id          INTEGER PRIMARY KEY,
                name        TEXT NOT NULL,
                hash        BLOB NOT NULL UNIQUE,
                prefix      TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                revoked_at  INTEGER
            );",
        )?;
        Ok(Self { conn })
    }

    /// Changes whenever another connection commits a write. Cheap to poll.
    pub fn data_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA data_version", [], |r| r.get(0))?)
    }

    /// Adds or replaces an upstream. The first upstream becomes the default.
    pub fn put_upstream(
        &mut self,
        name: &str,
        base_url: &str,
        api_key_enc: &[u8],
        make_default: bool,
    ) -> Result<()> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("upstream name may only contain letters, digits, '-' and '_'");
        }
        let tx = self.conn.transaction()?;
        let others: i64 = tx.query_row(
            "SELECT COUNT(*) FROM upstreams WHERE name != ?1",
            [name],
            |r| r.get(0),
        )?;
        let was_default: bool = tx
            .query_row(
                "SELECT is_default FROM upstreams WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false);
        let default = make_default || was_default || others == 0;
        if default {
            tx.execute("UPDATE upstreams SET is_default = 0", [])?;
        }
        tx.execute(
            "INSERT INTO upstreams (name, base_url, api_key_enc, is_default, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
                base_url = excluded.base_url,
                api_key_enc = excluded.api_key_enc,
                is_default = excluded.is_default",
            params![name, base_url, api_key_enc, default, now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_upstreams(&self) -> Result<Vec<UpstreamRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, base_url, api_key_enc, is_default FROM upstreams ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(UpstreamRow {
                name: r.get(0)?,
                base_url: r.get(1)?,
                api_key_enc: r.get(2)?,
                is_default: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn remove_upstream(&self, name: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM upstreams WHERE name = ?1", [name])?
            > 0)
    }

    pub fn create_key(&self, name: &str, hash: &[u8], prefix: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO keys (name, hash, prefix, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, hash, prefix, now()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_keys(&self) -> Result<Vec<KeyRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, hash, prefix, created_at, revoked_at FROM keys ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(KeyRow {
                id: r.get(0)?,
                name: r.get(1)?,
                hash: r.get(2)?,
                prefix: r.get(3)?,
                created_at: r.get(4)?,
                revoked_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn revoke_key(&self, id: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE keys SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now(), id],
        )? > 0)
    }
}
