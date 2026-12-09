use super::*;
use serde_json::{Value, json};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

pub(super) async fn migrate(c: &Connection) -> Result<()> {
    for (table, column) in [
        ("users", "password_epoch"),
        ("sessions", "password_epoch"),
        ("sessions", "mfa_verified_at"),
        ("sessions", "password_verified_at"),
    ] {
        let mut rows = c.query(&format!("PRAGMA table_info({table})"), ()).await?;
        let mut found = false;
        while let Some(row) = rows.next().await? {
            found |= row.get::<String>(1)? == column;
        }
        drop(rows);
        if !found {
            c.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0"),
                (),
            )
            .await?;
        }
    }
    for sql in [
        "CREATE TABLE IF NOT EXISTS passkeys(credential_id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,name TEXT NOT NULL,credential TEXT NOT NULL,created INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS passkeys_owner ON passkeys(user_id)",
        "CREATE TABLE IF NOT EXISTS webauthn_subjects(user_id INTEGER PRIMARY KEY,uuid TEXT NOT NULL UNIQUE)",
        "CREATE TABLE IF NOT EXISTS password_resets(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires INTEGER NOT NULL,password_epoch INTEGER NOT NULL)",
    ] {
        c.execute(sql, ()).await?;
    }
    Ok(())
}
impl Store {
    pub async fn verified_epoch(&self, id: i64, hash: &str) -> Result<Option<i64>> {
        let mut rows = self
            .connection
            .query(
                "SELECT password_epoch FROM users WHERE id=?1 AND password=?2 AND disabled=0",
                turso::params![id, hash],
            )
            .await?;
        rows.next()
            .await?
            .map(|r| r.get(0).map_err(Into::into))
            .transpose()
    }
    pub async fn epoch_valid(&self, id: i64, epoch: i64) -> Result<bool> {
        let mut rows = self
            .connection
            .query(
                "SELECT id FROM users WHERE id=?1 AND password_epoch=?2 AND disabled=0",
                turso::params![id, epoch],
            )
            .await?;
        Ok(rows.next().await?.is_some())
    }
    pub async fn verified_session(&self, id: i64, epoch: i64, mfa: bool) -> Result<Option<String>> {
        let raw = token();
        self.connection
            .execute("DELETE FROM sessions WHERE expires<=?1", [now()])
            .await?;
        let changed=self.connection.execute("INSERT INTO sessions(hash,user_id,expires,password_epoch,mfa_verified_at,password_verified_at) SELECT ?1,id,?3,password_epoch,?4,?6 FROM users WHERE id=?2 AND password_epoch=?5 AND disabled=0",turso::params![digest(&raw),id,now()+28800,if mfa {now()} else {0},epoch,now()]).await?;
        Ok((changed == 1).then_some(raw))
    }
    pub async fn recent(&self, raw: &str, id: i64) -> Result<bool> {
        let mut rows=self.connection.query("SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=?1 AND u.id=?2 AND s.expires>?3 AND u.disabled=0 AND s.password_epoch=u.password_epoch AND s.password_verified_at>?4 AND (NOT EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id=u.id) OR s.mfa_verified_at>?4)",turso::params![digest(raw),id,now(),now()-300]).await?;
        Ok(rows.next().await?.is_some())
    }
    pub async fn passkeys(&self, id: i64) -> Result<Vec<Passkey>> {
        let mut rows = self
            .connection
            .query("SELECT credential FROM passkeys WHERE user_id=?1", [id])
            .await?;
        let mut keys = Vec::new();
        while let Some(row) = rows.next().await? {
            keys.push(serde_json::from_str(&row.get::<String>(0)?)?);
        }
        Ok(keys)
    }
    pub async fn passkey_list(&self, id: i64) -> Result<Vec<Value>> {
        let mut rows = self
            .connection
            .query(
                "SELECT credential_id,name,created FROM passkeys WHERE user_id=?1 ORDER BY created",
                [id],
            )
            .await?;
        let mut list = Vec::new();
        while let Some(row) = rows.next().await? {
            list.push(json!({"id":row.get::<String>(0)?,"name":row.get::<String>(1)?,"created":row.get::<i64>(2)?}));
        }
        Ok(list)
    }
    pub async fn subject(&self, id: i64) -> Result<Uuid> {
        self.connection
            .execute(
                "INSERT OR IGNORE INTO webauthn_subjects VALUES(?1,?2)",
                turso::params![id, Uuid::new_v4().to_string()],
            )
            .await?;
        let mut rows = self
            .connection
            .query("SELECT uuid FROM webauthn_subjects WHERE user_id=?1", [id])
            .await?;
        Ok(Uuid::parse_str(
            &rows
                .next()
                .await?
                .ok_or("missing subject")?
                .get::<String>(0)?,
        )?)
    }
    pub async fn add_passkey(&self, id: i64, name: &str, key: &Passkey) -> Result<bool> {
        let changed = self
            .connection
            .execute(
                "INSERT OR IGNORE INTO passkeys VALUES(?1,?2,?3,?4,?5)",
                turso::params![
                    hex::encode(key.cred_id().as_slice()),
                    id,
                    name,
                    serde_json::to_string(key)?,
                    now()
                ],
            )
            .await?;
        Ok(changed == 1)
    }
    pub async fn update_passkey(&self, id: i64, key: &Passkey) -> Result<bool> {
        Ok(self
            .connection
            .execute(
                "UPDATE passkeys SET credential=?1 WHERE user_id=?2 AND credential_id=?3",
                turso::params![
                    serde_json::to_string(key)?,
                    id,
                    hex::encode(key.cred_id().as_slice())
                ],
            )
            .await?
            == 1)
    }
    pub async fn remove_passkey(&self, id: i64, credential: &str) -> Result<bool> {
        Ok(self.connection.execute("DELETE FROM passkeys WHERE user_id=?1 AND credential_id=?2 AND (SELECT COUNT(*) FROM passkeys WHERE user_id=?1)>1",turso::params![id,credential]).await?==1)
    }
    pub async fn change_password(&self, id: i64, old: &str, new: &str) -> Result<bool> {
        Ok(self.connection.execute("UPDATE users SET password=?1,password_epoch=password_epoch+1 WHERE id=?2 AND password=?3 AND disabled=0",turso::params![new,id,old]).await?==1)
    }
    pub async fn reset_eligible(&self, email: &str) -> Result<bool> {
        let mut rows = self
            .connection
            .query(
                "SELECT 1 FROM users WHERE email=?1 AND disabled=0",
                [email.to_lowercase()],
            )
            .await?;
        Ok(rows.next().await?.is_some())
    }
    pub async fn reset_token(&self, email: &str) -> Result<Option<String>> {
        self.connection
            .execute("DELETE FROM password_resets WHERE expires<=?1", [now()])
            .await?;
        let raw = token();
        let changed=self.connection.execute("INSERT INTO password_resets SELECT ?1,id,?2,password_epoch FROM users WHERE email=?3 AND disabled=0",turso::params![digest(&raw),now()+900,email.to_lowercase()]).await?;
        Ok((changed == 1).then_some(raw))
    }
    pub async fn reset_valid(&self, raw: &str) -> Result<bool> {
        let mut rows=self.connection.query("SELECT 1 FROM password_resets r JOIN users u ON u.id=r.user_id WHERE r.hash=?1 AND r.expires>?2 AND r.password_epoch=u.password_epoch AND u.disabled=0",turso::params![digest(raw),now()]).await?;
        Ok(rows.next().await?.is_some())
    }
    pub async fn reset_password(&self, raw: &str, hash: &str) -> Result<bool> {
        // One epoch change consumes every reset token and session atomically.
        Ok(self.connection.execute("UPDATE users SET password=?1,password_epoch=password_epoch+1 WHERE disabled=0 AND EXISTS(SELECT 1 FROM password_resets r WHERE r.hash=?2 AND r.user_id=users.id AND r.password_epoch=users.password_epoch AND r.expires>?3)",turso::params![hash,digest(raw),now()]).await?==1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{App, router};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn request(
        app: &Arc<App>,
        method: &str,
        path: &str,
        body: Value,
        raw: &str,
    ) -> StatusCode {
        router(app.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("origin", "https://portal.example")
                    .header("content-type", "application/json")
                    .header("cookie", format!("__Host-ai_session={raw}"))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn expired_tokens_and_password_epoch_races_fail_closed() {
        let store = Store::open(":memory:").await.unwrap();
        let hash = password_hash("synthetic-test-password").unwrap();
        store
            .create_user("user@example.com", &hash, false)
            .await
            .unwrap();
        let reset = store
            .reset_token("user@example.com")
            .await
            .unwrap()
            .unwrap();
        store
            .connection
            .execute("UPDATE password_resets SET expires=?1", [now() - 1])
            .await
            .unwrap();
        assert!(!store.reset_valid(&reset).await.unwrap());
        assert!(!store.reset_password(&reset, &hash).await.unwrap());
        let pending_reset = store
            .reset_token("user@example.com")
            .await
            .unwrap()
            .unwrap();
        let session = store.session(1).await.unwrap();
        assert!(store.recent(&session, 1).await.unwrap());
        store
            .connection
            .execute("UPDATE sessions SET password_verified_at=?1", [now() - 301])
            .await
            .unwrap();
        assert!(!store.recent(&session, 1).await.unwrap());
        assert!(store.authenticate(&session, false).await.unwrap().is_some());
        let epoch = store.verified_epoch(1, &hash).await.unwrap().unwrap();
        let new_hash = password_hash("new-synthetic-password").unwrap();
        assert!(store.change_password(1, &hash, &new_hash).await.unwrap());
        assert!(
            store
                .verified_session(1, epoch, true)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.verified_epoch(1, &hash).await.unwrap().is_none());
        assert!(!store.reset_password(&pending_reset, &hash).await.unwrap());
        assert!(store.authenticate(&session, false).await.unwrap().is_none());
    }
    #[tokio::test]
    async fn legacy_schema_migrates_and_corrupt_passkeys_do_not_disable_mfa() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("old.db");
        let path = path.to_str().unwrap();
        let db = Builder::new_local(path).build().await.unwrap();
        let c = db.connect().unwrap();
        c.execute("CREATE TABLE users(id INTEGER PRIMARY KEY,email TEXT NOT NULL UNIQUE,password TEXT NOT NULL,admin INTEGER NOT NULL DEFAULT 0,disabled INTEGER NOT NULL DEFAULT 0)",()).await.unwrap();
        c.execute("CREATE TABLE sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires INTEGER NOT NULL)",()).await.unwrap();
        drop(c);
        drop(db);
        let store = Store::open(path).await.unwrap();
        let hash = password_hash("synthetic-test-password").unwrap();
        store
            .create_user("user@example.com", &hash, false)
            .await
            .unwrap();
        let raw = store.session(1).await.unwrap();
        store
            .connection
            .execute("INSERT INTO passkeys VALUES('bad',1,'broken','{}',0)", ())
            .await
            .unwrap();
        assert!(store.passkeys(1).await.is_err());
        assert!(store.authenticate(&raw, false).await.unwrap().is_none());
    }
    #[tokio::test]
    async fn mfa_session_age_expires_only_sensitive_account_access() {
        let store = Store::open(":memory:").await.unwrap();
        let hash = password_hash("synthetic-test-password").unwrap();
        store
            .create_user("user@example.com", &hash, false)
            .await
            .unwrap();
        store
            .connection
            .execute("INSERT INTO passkeys VALUES('test',1,'test','{}',0)", ())
            .await
            .unwrap();
        let raw = store.verified_session(1, 0, true).await.unwrap().unwrap();
        assert!(store.recent(&raw, 1).await.unwrap());
        store
            .connection
            .execute("UPDATE sessions SET mfa_verified_at=?1", [now() - 301])
            .await
            .unwrap();
        assert!(!store.recent(&raw, 1).await.unwrap());
        assert!(store.authenticate(&raw, false).await.unwrap().is_some());
    }
    #[tokio::test]
    async fn every_key_and_admin_write_requires_recent_password_and_mfa() {
        let store = Store::open(":memory:").await.unwrap();
        let hash = password_hash("synthetic-test-password").unwrap();
        store
            .create_user("admin@example.com", &hash, true)
            .await
            .unwrap();
        store
            .create_user("member@example.com", &hash, false)
            .await
            .unwrap();
        let raw = store.session(1).await.unwrap();
        let key = store.create_key(1, "existing").await.unwrap();
        let key_id = digest(&key);
        let app = App::new(
            store,
            token(),
            "https://portal.example".into(),
            "http://127.0.0.1:1".into(),
            vec!["model".into()],
        )
        .unwrap();
        let writes = [
            ("POST", "/portal/keys".to_owned(), json!({"name":"new"})),
            (
                "PUT",
                format!("/portal/keys/{key_id}"),
                json!({"restricted":false}),
            ),
            ("DELETE", format!("/portal/keys/{key_id}"), Value::Null),
            (
                "POST",
                "/portal/users".to_owned(),
                json!({"email":"new@example.com","password":"synthetic-new-password"}),
            ),
            ("DELETE", "/portal/users/2".to_owned(), Value::Null),
        ];
        app.store
            .lock()
            .await
            .connection
            .execute("UPDATE sessions SET password_verified_at=?1", [now() - 301])
            .await
            .unwrap();
        for (method, path, body) in &writes {
            assert_eq!(
                request(&app, method, path, body.clone(), &raw).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
        assert_eq!(
            request(&app, "GET", "/portal/users", Value::Null, &raw).await,
            StatusCode::OK
        );
        {
            let store = app.store.lock().await;
            store
                .connection
                .execute(
                    "INSERT INTO passkeys VALUES('fixture',1,'fixture','{}',0)",
                    (),
                )
                .await
                .unwrap();
            store
                .connection
                .execute(
                    "UPDATE sessions SET password_verified_at=?1,mfa_verified_at=?2",
                    turso::params![now(), now() - 301],
                )
                .await
                .unwrap();
        }
        for (method, path, body) in &writes {
            assert_eq!(
                request(&app, method, path, body.clone(), &raw).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
        assert_eq!(app.store.lock().await.users().await.unwrap().len(), 2);
        assert!(
            app.store
                .lock()
                .await
                .authenticate_key(&key)
                .await
                .unwrap()
                .is_some()
        );
        app.store
            .lock()
            .await
            .connection
            .execute("UPDATE sessions SET mfa_verified_at=?1", [now()])
            .await
            .unwrap();
        let expected = [
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::NO_CONTENT,
            StatusCode::CREATED,
            StatusCode::NO_CONTENT,
        ];
        for ((method, path, body), expected) in writes.iter().zip(expected) {
            assert_eq!(
                request(&app, method, path, body.clone(), &raw).await,
                expected,
                "{method} {path}"
            );
        }
    }
}
