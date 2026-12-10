use super::*;
use serde_json::{Value, json};

pub const MAX_CHATS: i64 = 200;
pub const MAX_MESSAGES: i64 = 200;
pub const MAX_CONTENT: usize = 128 * 1024;
const TITLE_CHARS: usize = 60;

pub(super) async fn migrate(c: &Connection) -> Result<()> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,title TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS chats_owner ON chats(user_id,updated)",
        "CREATE TABLE IF NOT EXISTS chat_messages(id INTEGER PRIMARY KEY,chat_id TEXT NOT NULL,role TEXT NOT NULL,content TEXT NOT NULL,model TEXT NOT NULL,created INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS chat_messages_chat ON chat_messages(chat_id,id)",
        // No route deletes users; this keeps an operator delete from leaving chats behind.
        "CREATE TRIGGER IF NOT EXISTS users_delete_chats AFTER DELETE ON users BEGIN DELETE FROM chat_messages WHERE chat_id IN (SELECT id FROM chats WHERE user_id=old.id); DELETE FROM chats WHERE user_id=old.id; END",
    ] {
        c.execute(sql, ()).await?;
    }
    Ok(())
}

pub fn title(prompt: &str) -> String {
    let words = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    match words.char_indices().nth(TITLE_CHARS) {
        Some((end, _)) => format!("{}…", words[..end].trim_end()),
        None => words,
    }
}

/// Returns about 40 characters on each side of the first ASCII-case-insensitive match.
pub fn snippet(text: &str, query: &str) -> String {
    let Some(start) = text.to_ascii_lowercase().find(&query.to_ascii_lowercase()) else {
        return String::new();
    };
    let end = start + query.len();
    let from = text[..start]
        .char_indices()
        .rev()
        .nth(39)
        .map_or(0, |(index, _)| index);
    let to = text[end..]
        .char_indices()
        .nth(40)
        .map_or(text.len(), |(index, _)| end + index);
    let words = text[from..to]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{}{words}{}",
        if from > 0 { "…" } else { "" },
        if to < text.len() { "…" } else { "" }
    )
}

impl Store {
    pub async fn chats(&self, user: i64) -> Result<Vec<Value>> {
        let mut rows = self
            .connection
            .query(
                "SELECT id,title,updated FROM chats WHERE user_id=?1 ORDER BY updated DESC,created DESC",
                [user],
            )
            .await?;
        let mut chats = Vec::new();
        while let Some(row) = rows.next().await? {
            chats.push(json!({"id":row.get::<String>(0)?,"title":row.get::<String>(1)?,"updated":row.get::<i64>(2)?}));
        }
        Ok(chats)
    }

    /// Finds the user's chats whose title or messages contain `query`, without regard to ASCII case.
    pub async fn search_chats(&self, user: i64, query: &str) -> Result<Vec<Value>> {
        let query = query.trim();
        if query.is_empty() || query.chars().count() > 200 {
            return Err(InvalidInput("search must contain 1 to 200 characters").into());
        }
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let mut rows = self
            .connection
            .query(
                "SELECT c.id,c.title,c.updated,(SELECT m.content FROM chat_messages m WHERE m.chat_id=c.id AND m.content LIKE ?2 ESCAPE '\\' ORDER BY m.id LIMIT 1) FROM chats c WHERE c.user_id=?1 AND (c.title LIKE ?2 ESCAPE '\\' OR EXISTS(SELECT 1 FROM chat_messages m WHERE m.chat_id=c.id AND m.content LIKE ?2 ESCAPE '\\')) ORDER BY c.updated DESC,c.created DESC LIMIT 50",
                turso::params![user, pattern],
            )
            .await?;
        let mut chats = Vec::new();
        while let Some(row) = rows.next().await? {
            let content = row.get::<Option<String>>(3)?;
            chats.push(json!({"id":row.get::<String>(0)?,"title":row.get::<String>(1)?,"updated":row.get::<i64>(2)?,"snippet":content.map(|text| snippet(&text, query)).unwrap_or_default()}));
        }
        Ok(chats)
    }

    pub async fn chat(&self, user: i64, id: &str) -> Result<Option<Value>> {
        let mut rows = self
            .connection
            .query(
                "SELECT title,created,updated FROM chats WHERE id=?1 AND user_id=?2",
                turso::params![id, user],
            )
            .await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        let (title, created, updated) = (
            row.get::<String>(0)?,
            row.get::<i64>(1)?,
            row.get::<i64>(2)?,
        );
        drop(rows);
        let mut rows = self
            .connection
            .query(
                "SELECT role,content,model,created FROM chat_messages WHERE chat_id=?1 ORDER BY id",
                [id],
            )
            .await?;
        let mut messages = Vec::new();
        while let Some(row) = rows.next().await? {
            messages.push(json!({"role":row.get::<String>(0)?,"content":row.get::<String>(1)?,"model":row.get::<String>(2)?,"created":row.get::<i64>(3)?}));
        }
        Ok(Some(
            json!({"id":id,"title":title,"created":created,"updated":updated,"messages":messages}),
        ))
    }

    /// Saves one complete exchange. Creates the chat when `id` is None. Returns None for a chat the user does not own.
    pub async fn save_exchange(
        &self,
        user: i64,
        id: Option<&str>,
        model: &str,
        prompt: &str,
        answer: &str,
    ) -> Result<Option<Value>> {
        for text in [prompt, answer] {
            if text.trim().is_empty() || text.len() > MAX_CONTENT {
                return Err(InvalidInput("messages must contain 1 to 131072 bytes").into());
            }
        }
        // Dropping the transaction, also on a cancelled request, rolls it back.
        let transaction = self.connection.unchecked_transaction().await?;
        let result = self.append(user, id, model, prompt, answer).await;
        if matches!(result, Ok(Some(_))) {
            transaction.commit().await?;
        }
        result
    }

    async fn append(
        &self,
        user: i64,
        id: Option<&str>,
        model: &str,
        prompt: &str,
        answer: &str,
    ) -> Result<Option<Value>> {
        let time = now();
        let (id, title) = match id {
            None => {
                if self
                    .count(
                        "SELECT count(*) FROM chats WHERE user_id=?1",
                        turso::Value::Integer(user),
                    )
                    .await?
                    >= MAX_CHATS
                {
                    return Err(InvalidInput("delete an old chat first").into());
                }
                let (id, title) = (token(), title(prompt));
                self.connection
                    .execute(
                        "INSERT INTO chats(id,user_id,title,created,updated) VALUES(?1,?2,?3,?4,?4)",
                        turso::params![id.as_str(), user, title.as_str(), time],
                    )
                    .await?;
                (id, title)
            }
            Some(id) => {
                let mut rows = self
                    .connection
                    .query(
                        "SELECT title FROM chats WHERE id=?1 AND user_id=?2",
                        turso::params![id, user],
                    )
                    .await?;
                let Some(row) = rows.next().await? else {
                    return Ok(None);
                };
                let title = row.get::<String>(0)?;
                drop(rows);
                if self
                    .count(
                        "SELECT count(*) FROM chat_messages WHERE chat_id=?1",
                        turso::Value::Text(id.to_owned()),
                    )
                    .await?
                    + 2
                    > MAX_MESSAGES
                {
                    return Err(InvalidInput("this chat is full; start a new chat").into());
                }
                self.connection
                    .execute(
                        "UPDATE chats SET updated=?1 WHERE id=?2 AND user_id=?3",
                        turso::params![time, id, user],
                    )
                    .await?;
                (id.to_owned(), title)
            }
        };
        for (role, content) in [("user", prompt), ("assistant", answer)] {
            self.connection
                .execute(
                    "INSERT INTO chat_messages(chat_id,role,content,model,created) VALUES(?1,?2,?3,?4,?5)",
                    turso::params![id.as_str(), role, content, model, time],
                )
                .await?;
        }
        Ok(Some(json!({"id":id,"title":title})))
    }

    async fn count(&self, sql: &str, key: turso::Value) -> Result<i64> {
        let mut rows = self.connection.query(sql, [key]).await?;
        Ok(match rows.next().await? {
            Some(row) => row.get(0)?,
            None => 0,
        })
    }

    pub async fn rename_chat(&self, user: i64, id: &str, title: &str) -> Result<bool> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > 80 {
            return Err(InvalidInput("chat title must contain 1 to 80 characters").into());
        }
        let changed = self
            .connection
            .execute(
                "UPDATE chats SET title=?1 WHERE id=?2 AND user_id=?3",
                turso::params![title, id, user],
            )
            .await?;
        Ok(changed > 0)
    }

    pub async fn delete_chat(&self, user: i64, id: &str) -> Result<bool> {
        // Dropping the transaction, also on a cancelled request, rolls it back.
        let transaction = self.connection.unchecked_transaction().await?;
        let result = self.delete_owned(user, id).await;
        if matches!(result, Ok(true)) {
            transaction.commit().await?;
        }
        result
    }

    async fn delete_owned(&self, user: i64, id: &str) -> Result<bool> {
        let changed = self
            .connection
            .execute(
                "DELETE FROM chats WHERE id=?1 AND user_id=?2",
                turso::params![id, user],
            )
            .await?;
        if changed > 0 {
            self.connection
                .execute("DELETE FROM chat_messages WHERE chat_id=?1", [id])
                .await?;
        }
        Ok(changed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deleting_a_user_deletes_only_their_chats() {
        let store = Store::open(":memory:").await.unwrap();
        for email in ["a@example.com", "b@example.com"] {
            store.create_user(email, "hash", false).await.unwrap();
        }
        for user in [1, 2] {
            store
                .save_exchange(user, None, "model", "prompt", "answer")
                .await
                .unwrap();
        }
        store
            .connection
            .execute("DELETE FROM users WHERE id=1", ())
            .await
            .unwrap();
        assert!(store.chats(1).await.unwrap().is_empty());
        assert_eq!(store.chats(2).await.unwrap().len(), 1);
        let mut rows = store
            .connection
            .query("SELECT count(*) FROM chat_messages", ())
            .await
            .unwrap();
        let left: i64 = rows.next().await.unwrap().unwrap().get(0).unwrap();
        assert_eq!(left, 2);
    }

    #[tokio::test]
    async fn a_dropped_transaction_rolls_back_and_frees_the_connection() {
        let store = Store::open(":memory:").await.unwrap();
        store
            .create_user("a@example.com", "hash", false)
            .await
            .unwrap();
        let transaction = store.connection.unchecked_transaction().await.unwrap();
        store
            .append(1, None, "model", "abandoned", "answer")
            .await
            .unwrap();
        drop(transaction);
        store
            .save_exchange(1, None, "model", "kept", "answer")
            .await
            .unwrap();
        let chats = store.chats(1).await.unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0]["title"], "kept");
    }

    #[test]
    fn snippets_cut_on_characters_around_the_match() {
        assert_eq!(snippet("Say Hello there", "hello"), "Say Hello there");
        let text = format!("{}needle{}", "é".repeat(50), "界".repeat(50));
        let cut = snippet(&text, "NEEDLE");
        assert_eq!(
            cut,
            format!("…{}needle{}…", "é".repeat(40), "界".repeat(40))
        );
        assert_eq!(snippet("no match", "x"), "");
    }

    #[test]
    fn titles_collapse_space_and_cut_on_characters() {
        assert_eq!(title(" a\n b "), "a b");
        let cut = title(&"界".repeat(70));
        assert_eq!(cut.chars().count(), 61);
        assert!(cut.ends_with('…'));
    }
}
