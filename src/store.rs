mod chats;
mod security;

use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use turso::{Builder, Connection, Database};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug)]
pub struct InvalidInput(pub &'static str);
impl std::fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for InvalidInput {}

pub struct Store {
    _database: Database,
    connection: Connection,
}

#[derive(Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub admin: bool,
    pub disabled: bool,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub fn password_hash(password: &str) -> Result<String> {
    if !(16..=256).contains(&password.len()) {
        return Err(InvalidInput("password must contain 16 to 256 bytes").into());
    }
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

pub fn password_matches(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

impl Store {
    pub async fn open(path: &str) -> Result<Self> {
        let database = Builder::new_local(path).build().await?;
        let connection = database.connect()?;
        for sql in [
            "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS api_keys (hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, prefix TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires)",
            "CREATE INDEX IF NOT EXISTS keys_owner ON api_keys(user_id)",
        ] {
            connection.execute(sql, ()).await?;
        }
        let mut columns = connection.query("PRAGMA table_info(api_keys)", ()).await?;
        let mut has_policy = false;
        while let Some(row) = columns.next().await? {
            if row.get::<String>(1)? == "restricted" {
                has_policy = true;
            }
        }
        drop(columns);
        if !has_policy {
            connection
                .execute(
                    "ALTER TABLE api_keys ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0",
                    (),
                )
                .await?;
        }
        security::migrate(&connection).await?;
        chats::migrate(&connection).await?;
        Ok(Self {
            _database: database,
            connection,
        })
    }

    pub async fn create_user(&self, email: &str, hash: &str, admin: bool) -> Result<()> {
        if email.len() > 254 || !email.contains('@') || email.chars().any(char::is_whitespace) {
            return Err(InvalidInput("invalid email").into());
        }
        self.connection
            .execute(
                "INSERT INTO users(email,password,admin) VALUES(?1,?2,?3)",
                turso::params![email.to_lowercase(), hash, i64::from(admin)],
            )
            .await
            .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> {
                match error {
                    turso::Error::Constraint(_) => InvalidInput("email already exists").into(),
                    other => other.into(),
                }
            })?;
        Ok(())
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        let mut rows = self
            .connection
            .query("SELECT id,email,admin,disabled FROM users ORDER BY id", ())
            .await?;
        let mut users = Vec::new();
        while let Some(row) = rows.next().await? {
            users.push(read_user(&row)?);
        }
        Ok(users)
    }

    pub async fn login_hash(&self, email: &str) -> Result<Option<(i64, String)>> {
        let mut rows = self
            .connection
            .query(
                "SELECT id,password FROM users WHERE email=?1 AND disabled=0",
                [email.to_lowercase()],
            )
            .await?;
        match rows.next().await? {
            Some(row) => Ok(Some((row.get(0)?, row.get(1)?))),
            None => Ok(None),
        }
    }

    pub async fn session(&self, id: i64) -> Result<String> {
        let raw = token();
        self.connection
            .execute("DELETE FROM sessions WHERE expires<=?1", [now()])
            .await?;
        self.connection
            .execute(
                "INSERT INTO sessions(hash,user_id,expires,password_epoch,password_verified_at) SELECT ?1,id,?3,password_epoch,?4 FROM users WHERE id=?2 AND disabled=0",
                turso::params![digest(&raw), id, now() + 28800, now()],
            )
            .await?;
        Ok(raw)
    }

    pub async fn authenticate(&self, raw: &str, api: bool) -> Result<Option<User>> {
        if api {
            return Ok(self.authenticate_key(raw).await?.map(|(user, _)| user));
        }
        let sql = "SELECT u.id,u.email,u.admin,u.disabled FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.hash=?1 AND s.expires>?2 AND u.disabled=0 AND s.password_epoch=u.password_epoch AND (NOT EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id=u.id) OR s.mfa_verified_at>0)";
        let mut rows = self
            .connection
            .query(sql, turso::params![digest(raw), now()])
            .await?;
        rows.next().await?.map(|row| read_user(&row)).transpose()
    }

    pub async fn authenticate_key(&self, raw: &str) -> Result<Option<(User, bool)>> {
        let mut rows=self.connection.query("SELECT u.id,u.email,u.admin,u.disabled,k.restricted FROM users u JOIN api_keys k ON u.id=k.user_id WHERE k.hash=?1 AND k.expires>?2 AND u.disabled=0",turso::params![digest(raw),now()]).await?;
        rows.next()
            .await?
            .map(|row| Ok((read_user(&row)?, row.get::<i64>(4)? != 0)))
            .transpose()
    }

    pub async fn logout(&self, raw: &str) -> Result<()> {
        self.connection
            .execute("DELETE FROM sessions WHERE hash=?1", [digest(raw)])
            .await?;
        Ok(())
    }

    pub async fn keys(&self, id: i64) -> Result<Vec<serde_json::Value>> {
        let mut rows = self.connection.query("SELECT hash,name,prefix,created,expires,restricted FROM api_keys WHERE user_id=?1 ORDER BY created DESC", [id]).await?;
        let mut keys = Vec::new();
        while let Some(row) = rows.next().await? {
            keys.push(serde_json::json!({"id":row.get::<String>(0)?,"name":row.get::<String>(1)?,"prefix":row.get::<String>(2)?,"created":row.get::<i64>(3)?,"expires":row.get::<i64>(4)?,"restricted":row.get::<i64>(5)?!=0}));
        }
        Ok(keys)
    }

    pub async fn create_key(&self, id: i64, name: &str) -> Result<String> {
        self.create_key_with_policy(id, name, false).await
    }

    pub async fn create_key_with_policy(
        &self,
        id: i64,
        name: &str,
        restricted: bool,
    ) -> Result<String> {
        if name.trim().is_empty() || name.len() > 80 {
            return Err(InvalidInput("key name must contain 1 to 80 bytes").into());
        }
        self.connection
            .execute("DELETE FROM api_keys WHERE expires<=?1", [now()])
            .await?;
        if self.keys(id).await?.len() >= 20 {
            return Err(InvalidInput("revoke an existing key first").into());
        }
        let raw = format!("ai_{}", token());
        self.connection
            .execute(
                "INSERT INTO api_keys(hash,user_id,name,prefix,created,expires,restricted) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                turso::params![
                    digest(&raw),
                    id,
                    name,
                    &raw[..11],
                    now(),
                    now() + 90 * 86400, i64::from(restricted)
                ],
            )
            .await?;
        Ok(raw)
    }

    pub async fn set_key_policy(&self, id: i64, hash: &str, restricted: bool) -> Result<bool> {
        let changed = self
            .connection
            .execute(
                "UPDATE api_keys SET restricted=?1 WHERE user_id=?2 AND hash=?3",
                turso::params![i64::from(restricted), id, hash],
            )
            .await?;
        Ok(changed > 0)
    }

    pub async fn revoke(&self, id: i64, hash: &str) -> Result<()> {
        self.connection
            .execute(
                "DELETE FROM api_keys WHERE user_id=?1 AND hash=?2",
                turso::params![id, hash],
            )
            .await?;
        Ok(())
    }

    pub async fn disable(&self, id: i64) -> Result<()> {
        self.connection
            .execute("UPDATE users SET disabled=1 WHERE id=?1 AND admin=0", [id])
            .await?;
        Ok(())
    }
}

fn read_user(row: &turso::Row) -> Result<User> {
    Ok(User {
        id: row.get(0)?,
        email: row.get(1)?,
        admin: row.get::<i64>(2)? != 0,
        disabled: row.get::<i64>(3)? != 0,
    })
}
