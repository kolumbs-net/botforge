//! SQLite: bots, their tools, and the activity log. Every row belongs to one
//! owner, by their id in `users`, and every query is scoped to it. The exceptions
//! are [`Store::bot_open_to`] and [`Store::shared_with`], which reach a bot its
//! owner has opened to others: they may ask it, never see inside or change it;
//! and [`Store::line_of_bot`], for the messages that come from WhatsApp.

use rusqlite::{Connection, OptionalExtension, params};

use crate::data::Database;
use crate::keys::Vault;
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS bots (
  owner        TEXT NOT NULL,
  name         TEXT NOT NULL,
  instructions TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL,
  PRIMARY KEY (owner, name)
);
CREATE TABLE IF NOT EXISTS tools (
  owner       TEXT NOT NULL,
  bot         TEXT NOT NULL,
  name        TEXT NOT NULL,
  description TEXT NOT NULL,
  params      TEXT NOT NULL,
  source      TEXT NOT NULL,
  updated_by  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (owner, bot, name),
  FOREIGN KEY (owner, bot) REFERENCES bots(owner, name) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS keys (
  owner      TEXT NOT NULL,
  name       TEXT NOT NULL,
  sealed     BLOB NOT NULL,
  last4      TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (owner, name)
);
CREATE TABLE IF NOT EXISTS activity (
  rowid  INTEGER PRIMARY KEY,
  owner  TEXT NOT NULL,
  ts     TEXT NOT NULL,
  caller TEXT NOT NULL,
  op     TEXT NOT NULL,
  bot    TEXT,
  ok     INTEGER NOT NULL,
  detail TEXT NOT NULL
);
";

/// Changes to the schema since the first release, in order. A database records
/// how many it has had in `user_version`; a new one gets them all. Add new
/// ones at the end and never edit one that has shipped.
const MIGRATIONS: &[&str] = &[
    // 1: what a bot thinks with: a provider, its model, and which of the
    // owner's keys to use. Empty until chosen.
    "ALTER TABLE bots ADD COLUMN provider TEXT NOT NULL DEFAULT '';
     ALTER TABLE bots ADD COLUMN model TEXT NOT NULL DEFAULT '';
     ALTER TABLE bots ADD COLUMN key_name TEXT NOT NULL DEFAULT ''",
    // 2: the profile page's own client id at the sign-in server.
    "CREATE TABLE oauth_clients (
       issuer    TEXT NOT NULL,
       callback  TEXT NOT NULL,
       client_id TEXT NOT NULL,
       PRIMARY KEY (issuer, callback)
     )",
    // 3: a lasting id for each bot, and who besides its owner may use it.
    // Every bot starts closed.
    "ALTER TABLE bots ADD COLUMN id TEXT NOT NULL DEFAULT '';
     UPDATE bots SET id = 'b-' || lower(hex(randomblob(8)));
     CREATE UNIQUE INDEX bots_id ON bots(id);
     ALTER TABLE bots ADD COLUMN signed_in TEXT NOT NULL DEFAULT 'nobody';
     ALTER TABLE bots ADD COLUMN anonymous INTEGER NOT NULL DEFAULT 0;
     CREATE TABLE bot_people (
       owner TEXT NOT NULL,
       bot   TEXT NOT NULL,
       email TEXT NOT NULL,
       PRIMARY KEY (owner, bot, email),
       FOREIGN KEY (owner, bot) REFERENCES bots(owner, name) ON DELETE CASCADE
     );
     CREATE INDEX bot_people_email ON bot_people(email)",
    // 4: conversations, so a bot remembers what was said before. `talker` is
    // the email (since 7, the id) of who the bot talks with: a conversation is theirs alone,
    // whatever name another person gives to one of their own.
    // `remembers` is how many earlier messages a bot sees.
    "ALTER TABLE bots ADD COLUMN remembers INTEGER NOT NULL DEFAULT 10;
     CREATE TABLE messages (
       id           INTEGER PRIMARY KEY,
       owner        TEXT NOT NULL,
       bot          TEXT NOT NULL,
       talker       TEXT NOT NULL,
       conversation TEXT NOT NULL,
       by_bot       INTEGER NOT NULL,
       text         TEXT NOT NULL,
       ts           TEXT NOT NULL,
       FOREIGN KEY (owner, bot) REFERENCES bots(owner, name) ON DELETE CASCADE
     );
     CREATE INDEX messages_conversation ON messages(owner, bot, talker, conversation, id)",
    // 5: what a bot says first in a chat on a site.
    "ALTER TABLE bots ADD COLUMN greeting TEXT NOT NULL DEFAULT ''",
    // 6: WhatsApp numbers, each its owner's alone, and the bot that answers
    // there. `people` holds phone numbers and WhatsApp user ids; `user_id` is
    // learned when a listed phone number writes, because WhatsApp can leave the
    // number out later. `whatsapp_seen` recognises messages sent twice.
    "CREATE TABLE whatsapp (
       number_id  TEXT PRIMARY KEY,
       owner      TEXT NOT NULL,
       phone      TEXT NOT NULL,
       token_key  TEXT NOT NULL,
       secret_key TEXT NOT NULL,
       verify     TEXT NOT NULL DEFAULT '',
       bot_id     TEXT UNIQUE REFERENCES bots(id) ON DELETE SET NULL,
       anyone     INTEGER NOT NULL DEFAULT 0
     );
     CREATE TABLE whatsapp_people (
       number_id TEXT NOT NULL REFERENCES whatsapp(number_id) ON DELETE CASCADE,
       person    TEXT NOT NULL,
       user_id   TEXT,
       PRIMARY KEY (number_id, person)
     );
     CREATE TABLE whatsapp_seen (
       message_id TEXT PRIMARY KEY,
       ts         INTEGER NOT NULL
     );
     CREATE INDEX whatsapp_seen_ts ON whatsapp_seen(ts)",
    // 7: users, each with a lasting id (a random UUID). Until now everything
    // belonged to an email; from here on `owner` is a user's id, and so is
    // `talker` for someone signed in. `account` is the sign-in server's id for
    // the user, unknown until they next sign in. Emails remain where they
    // name someone to a person: who a bot is shared with, and the log.
    "PRAGMA defer_foreign_keys = ON;
     CREATE TABLE users (
       id      TEXT PRIMARY KEY DEFAULT (
         lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' ||
         substr('89ab', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6)))),
       account TEXT UNIQUE,
       email   TEXT NOT NULL
     );
     INSERT INTO users (email)
       SELECT owner FROM bots UNION SELECT owner FROM keys UNION SELECT owner FROM activity UNION
       SELECT owner FROM whatsapp UNION SELECT talker FROM messages WHERE talker LIKE '%@%';
     UPDATE bots SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE tools SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE keys SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE activity SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE bot_people SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE messages SET owner = (SELECT id FROM users WHERE email = owner);
     UPDATE messages SET talker = (SELECT id FROM users WHERE email = talker) WHERE talker LIKE '%@%';
     UPDATE whatsapp SET owner = (SELECT id FROM users WHERE email = owner)",
];

/// One conversation: between a bot and one person, who may have several.
#[derive(Clone, Copy)]
pub struct Conversation<'a> {
    pub owner: &'a str,
    pub bot: &'a str,
    pub talker: &'a str,
    pub name: &'a str,
}

/// One message of a conversation.
#[derive(Debug, PartialEq, Eq)]
pub struct Said {
    pub by_bot: bool,
    pub text: String,
}

/// Which signed-in users, besides the owner, may use a bot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SignedIn {
    Nobody,
    Listed,
    Anyone,
}

impl SignedIn {
    fn name(self) -> &'static str {
        match self {
            Self::Nobody => "nobody",
            Self::Listed => "listed",
            Self::Anyone => "anyone",
        }
    }

    /// Anything unknown is read as closed.
    fn from_name(s: &str) -> Self {
        [Self::Listed, Self::Anyone].into_iter().find(|v| v.name() == s).unwrap_or(Self::Nobody)
    }
}

/// Who may use a bot besides its owner, who always may.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Access {
    pub signed_in: SignedIn,
    /// Counts only while `signed_in` is `listed`.
    pub people: Vec<String>,
    pub anonymous: bool,
}

/// Someone else's bot, as a person it is shared with sees it.
#[derive(Debug, Serialize)]
pub struct SharedBot {
    pub id: String,
    pub name: String,
    /// Their email.
    pub owner: String,
}

#[derive(Serialize)]
pub struct Bot {
    /// Never changes and never comes back: a bot made again under the same
    /// name has another one.
    pub id: String,
    pub name: String,
    pub instructions: String,
    /// What it says first to a visitor of a site.
    pub greeting: String,
    /// What it thinks with; all empty until chosen with set_model.
    pub provider: String,
    pub model: String,
    pub key: String,
    pub tools: Vec<String>,
    /// How many earlier messages of a conversation it sees.
    pub remembers: u32,
    pub access: Access,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct Tool {
    pub bot: String,
    pub name: String,
    pub description: String,
    pub params: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Serialize)]
pub struct Activity {
    pub ts: String,
    pub caller: String,
    pub op: String,
    pub bot: Option<String>,
    pub ok: bool,
    pub detail: String,
}

/// A WhatsApp number and the bot that answers there.
#[derive(Clone, Debug, Serialize)]
pub struct Line {
    /// Meta's id for the number.
    pub number_id: String,
    #[serde(skip)]
    pub owner: String,
    pub phone: String,
    pub token_key: String,
    pub secret_key: String,
    /// The word Meta must repeat when it checks the bot's address.
    #[serde(skip)]
    pub verify: String,
    pub bot: Option<String>,
    #[serde(skip)]
    pub bot_id: Option<String>,
    /// Whether anyone may write to the bot, or only `people`.
    pub anyone: bool,
    pub people: Vec<String>,
}

/// A stored API key as anyone may see it: never the key itself.
#[derive(Serialize)]
pub struct KeyInfo {
    pub name: String,
    pub last4: String,
    pub updated_at: String,
}

pub struct Store {
    conn: Connection,
    vault: Option<Vault>,
    /// Holds a folder for each user, named by their id.
    folders: PathBuf,
}

/// Databases that belong to a store in memory are as temporary as it is.
impl Drop for Store {
    fn drop(&mut self) {
        if self.conn.path().is_none_or(str::is_empty) {
            let _ = std::fs::remove_dir_all(&self.folders);
        }
    }
}

fn now() -> String {
    chrono::Local::now().to_rfc3339()
}

fn db_err(e: rusqlite::Error) -> String {
    e.to_string()
}

const BOT_COLUMNS: &str = "name, instructions, provider, model, key_name, created_at, updated_at, id, signed_in, anonymous, remembers, \
     greeting";

const LINE: &str = "SELECT w.number_id, w.owner, w.phone, w.token_key, w.secret_key, w.verify, b.name, w.bot_id, w.anyone
     FROM whatsapp w LEFT JOIN bots b ON b.id = w.bot_id";

fn line_row(r: &rusqlite::Row) -> rusqlite::Result<Line> {
    Ok(Line {
        number_id: r.get(0)?,
        owner: r.get(1)?,
        phone: r.get(2)?,
        token_key: r.get(3)?,
        secret_key: r.get(4)?,
        verify: r.get(5)?,
        bot: r.get(6)?,
        bot_id: r.get(7)?,
        anyone: r.get(8)?,
        people: Vec::new(),
    })
}

fn bot_row(r: &rusqlite::Row) -> rusqlite::Result<Bot> {
    Ok(Bot {
        name: r.get(0)?,
        instructions: r.get(1)?,
        provider: r.get(2)?,
        model: r.get(3)?,
        key: r.get(4)?,
        tools: Vec::new(),
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
        id: r.get(7)?,
        access: Access {
            signed_in: SignedIn::from_name(&r.get::<_, String>(8)?),
            people: Vec::new(),
            anonymous: r.get(9)?,
        },
        remembers: r.get(10)?,
        greeting: r.get(11)?,
    })
}

fn migrate(conn: &Connection, path: &str) -> Result<(), String> {
    let done: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db_err)?;
    if done > 0 && (done as usize) < MIGRATIONS.len() && path != ":memory:" {
        copy(conn, &format!("{path}.before-{}", MIGRATIONS.len())).map_err(|e| format!("cannot copy the database before changing it: {e}"))?;
    }
    for (i, step) in MIGRATIONS.iter().enumerate().skip(done as usize) {
        conn.execute_batch(&format!("BEGIN; {step}; PRAGMA user_version = {}; COMMIT;", i + 1))
            .map_err(|e| format!("database migration {} failed: {e}", i + 1))?;
    }
    Ok(())
}

/// The database as it is now, in a file of its own that only we can read.
fn copy(conn: &Connection, to: &str) -> Result<(), String> {
    std::fs::write(to, "").map_err(|e| e.to_string())?;
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    conn.execute("VACUUM INTO ?1", [to]).map(|_| ()).map_err(db_err)
}

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(db_err)?;
        if path != ":memory:" {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot restrict permissions on {path}: {e}"))?;
        }
        conn.execute_batch("PRAGMA foreign_keys = ON;").map_err(db_err)?;
        conn.execute_batch(SCHEMA).map_err(db_err)?;
        migrate(&conn, path)?;
        let folders = if path == ":memory:" {
            let id: String = conn.query_row("SELECT lower(hex(randomblob(8)))", [], |r| r.get(0)).map_err(db_err)?;
            std::env::temp_dir().join(format!("botforge-{id}"))
        } else {
            PathBuf::from(path).with_file_name("users")
        };
        Ok(Self { conn, vault: None, folders })
    }

    /// The database of a user, in the folder that is theirs.
    pub fn database(&self, owner: &str) -> Database {
        Database::at(self.folders.join(owner).join("data.db"))
    }

    /// The master key that seals API keys; without one, keys cannot be stored.
    pub fn with_vault(mut self, vault: Option<Vault>) -> Self {
        self.vault = vault;
        self
    }

    /// The id of the user who has just signed in: `account` is the sign-in
    /// server's id for them, and `email` their address there. A user from
    /// before there were ids is recognised by email, once. After that the
    /// account is who they are, and someone else who gets the same email is
    /// a new user.
    pub fn signed_in(&self, account: &str, email: &str) -> Result<String, String> {
        let known: Option<(String, String)> = self
            .conn
            .query_row("SELECT id, email FROM users WHERE account = ?1", [account], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(db_err)?;
        if let Some((id, known)) = known {
            if known != email {
                self.conn.execute("UPDATE users SET email = ?2 WHERE id = ?1", [&id, email]).map_err(db_err)?;
            }
            return Ok(id);
        }
        let one = |sql: &str| self.conn.query_row(sql, [account, email], |r| r.get(0)).optional().map_err(db_err);
        if let Some(id) = one("UPDATE users SET account = ?1 WHERE account IS NULL AND email = ?2 RETURNING id")? {
            return Ok(id);
        }
        one("INSERT INTO users (account, email) VALUES (?1, ?2) RETURNING id")?.ok_or_else(|| "cannot add the user".into())
    }

    /// Store an API key, sealed with the master key, or replace one of the same name.
    pub fn put_key(&self, owner: &str, name: &str, value: &str) -> Result<String, String> {
        let vault = self
            .vault
            .as_ref()
            .ok_or("API keys cannot be stored: this server has no master key")?;
        let sealed = vault.seal(owner, name, value)?;
        let chars: Vec<char> = value.chars().collect();
        let last4: String = chars[chars.len().saturating_sub(4)..].iter().collect();
        self.conn
            .execute(
                "INSERT INTO keys (owner, name, sealed, last4, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(owner, name) DO UPDATE SET sealed = ?3, last4 = ?4, updated_at = ?5",
                params![owner, name, sealed, last4, now()],
            )
            .map_err(db_err)?;
        Ok(last4)
    }

    pub fn keys(&self, owner: &str) -> Result<Vec<KeyInfo>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, last4, updated_at FROM keys WHERE owner = ?1 ORDER BY name")
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![owner], |r| {
                Ok(KeyInfo { name: r.get(0)?, last4: r.get(1)?, updated_at: r.get(2)? })
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    pub fn delete_key(&self, owner: &str, name: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute("DELETE FROM keys WHERE owner = ?1 AND name = ?2", params![owner, name])
            .map_err(db_err)?;
        if n == 0 { Err(format!("no key named {name}")) } else { Ok(()) }
    }

    /// The client id the profile page registered at `issuer` for `callback`.
    pub fn oauth_client(&self, issuer: &str, callback: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT client_id FROM oauth_clients WHERE issuer = ?1 AND callback = ?2",
                params![issuer, callback],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    pub fn put_oauth_client(&self, issuer: &str, callback: &str, id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO oauth_clients (issuer, callback, client_id) VALUES (?1, ?2, ?3)",
                params![issuer, callback, id],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    /// Seal again, with the current master key and for its owner's id, every
    /// key that only the previous master key opens, or that was sealed for its
    /// owner's email, as they were before users had ids. Returns how many were sealed again and how many
    /// opened with neither (left as they are).
    pub fn rotate(&self) -> Result<(usize, usize), String> {
        let Some(vault) = self.vault.as_ref() else {
            return Ok((0, 0));
        };
        let rows: Vec<(String, String, Vec<u8>, String)> = {
            let mut stmt = self.conn.prepare("SELECT owner, name, sealed, coalesce((SELECT email FROM users WHERE id = owner), '') FROM keys").map_err(db_err)?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db_err)?;
            rows.collect::<Result<_, _>>().map_err(db_err)?
        };
        let (mut rotated, mut unreadable) = (0, 0);
        for (owner, name, sealed, email) in rows {
            if vault.open_current(&owner, &name, &sealed).is_ok() {
                continue;
            }
            let Ok(plain) = vault.open(&owner, &name, &sealed).or_else(|_| vault.open(&email, &name, &sealed)) else {
                unreadable += 1;
                continue;
            };
            let resealed = vault.seal(&owner, &name, &plain)?;
            self.conn
                .execute(
                    "UPDATE keys SET sealed = ?3 WHERE owner = ?1 AND name = ?2",
                    params![owner, name, resealed],
                )
                .map_err(db_err)?;
            rotated += 1;
        }
        Ok((rotated, unreadable))
    }

    /// The key itself, for the model calls.
    pub fn key(&self, owner: &str, name: &str) -> Result<String, String> {
        let vault = self.vault.as_ref().ok_or("this server has no master key")?;
        let sealed: Vec<u8> = self
            .conn
            .query_row(
                "SELECT sealed FROM keys WHERE owner = ?1 AND name = ?2",
                params![owner, name],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| format!("no key named {name}"))?;
        vault.open(owner, name, &sealed)
    }

    pub fn create_bot(&self, owner: &str, name: &str, instructions: &str) -> Result<(), String> {
        let ts = now();
        match self.conn.execute(
            "INSERT INTO bots (owner, name, instructions, created_at, updated_at, id)
             VALUES (?1, ?2, ?3, ?4, ?4, 'b-' || lower(hex(randomblob(8))))",
            params![owner, name, instructions, ts],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(format!("bot {name} already exists"))
            }
            Err(e) => Err(db_err(e)),
        }
    }

    pub fn set_instructions(&self, owner: &str, name: &str, instructions: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE bots SET instructions = ?3, updated_at = ?4 WHERE owner = ?1 AND name = ?2",
                params![owner, name, instructions, now()],
            )
            .map_err(db_err)?;
        if n == 0 { Err(no_bot(name)) } else { Ok(()) }
    }

    pub fn set_memory(&self, owner: &str, name: &str, messages: u32) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE bots SET remembers = ?3, updated_at = ?4 WHERE owner = ?1 AND name = ?2",
                params![owner, name, messages, now()],
            )
            .map_err(db_err)?;
        if n == 0 { Err(no_bot(name)) } else { Ok(()) }
    }

    pub fn set_greeting(&self, owner: &str, name: &str, greeting: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE bots SET greeting = ?3, updated_at = ?4 WHERE owner = ?1 AND name = ?2",
                params![owner, name, greeting, now()],
            )
            .map_err(db_err)?;
        if n == 0 { Err(no_bot(name)) } else { Ok(()) }
    }

    pub fn set_model(&self, owner: &str, name: &str, provider: &str, model: &str, key: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "UPDATE bots SET provider = ?3, model = ?4, key_name = ?5, updated_at = ?6
                 WHERE owner = ?1 AND name = ?2",
                params![owner, name, provider, model, key, now()],
            )
            .map_err(db_err)?;
        if n == 0 { Err(no_bot(name)) } else { Ok(()) }
    }

    /// One bot, without its tool names and listed people.
    pub fn bot(&self, owner: &str, name: &str) -> Result<Bot, String> {
        self.conn
            .query_row(
                &format!("SELECT {BOT_COLUMNS} FROM bots WHERE owner = ?1 AND name = ?2"),
                params![owner, name],
                bot_row,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| no_bot(name))
    }

    pub fn delete_bot(&self, owner: &str, name: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute("DELETE FROM bots WHERE owner = ?1 AND name = ?2", params![owner, name])
            .map_err(db_err)?;
        if n == 0 { Err(no_bot(name)) } else { Ok(()) }
    }

    pub fn bots(&self, owner: &str) -> Result<Vec<Bot>, String> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {BOT_COLUMNS} FROM bots WHERE owner = ?1 ORDER BY name"))
            .map_err(db_err)?;
        let rows = stmt.query_map(params![owner], bot_row).map_err(db_err)?;
        let mut bots = rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?;
        for bot in &mut bots {
            bot.tools = self.tools(owner, &bot.name)?.into_iter().map(|t| t.name).collect();
            bot.access.people = self.people(owner, &bot.name)?;
        }
        Ok(bots)
    }

    fn people(&self, owner: &str, bot: &str) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT email FROM bot_people WHERE owner = ?1 AND bot = ?2 ORDER BY email")
            .map_err(db_err)?;
        let rows = stmt.query_map(params![owner, bot], |r| r.get(0)).map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    /// Change who may use a bot; what is `None` stays as it is. `people`
    /// replaces the whole list. Returns the access as it is afterwards.
    pub fn set_access(
        &self,
        owner: &str,
        name: &str,
        signed_in: Option<SignedIn>,
        people: Option<&[String]>,
        anonymous: Option<bool>,
    ) -> Result<Access, String> {
        // All or nothing: dropped before the commit, it leaves no half change.
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        let n = tx
            .execute(
                "UPDATE bots SET signed_in = coalesce(?3, signed_in), anonymous = coalesce(?4, anonymous), updated_at = ?5
                 WHERE owner = ?1 AND name = ?2",
                params![owner, name, signed_in.map(SignedIn::name), anonymous, now()],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(no_bot(name));
        }
        if let Some(people) = people {
            tx.execute("DELETE FROM bot_people WHERE owner = ?1 AND bot = ?2", params![owner, name]).map_err(db_err)?;
            for email in people {
                tx.execute(
                    "INSERT OR IGNORE INTO bot_people (owner, bot, email) VALUES (?1, ?2, ?3)",
                    params![owner, name, email],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        let people = self.people(owner, name)?;
        Ok(Access { people, ..self.bot(owner, name)?.access })
    }

    /// The last `limit` messages of a conversation, oldest first.
    pub fn said(&self, c: Conversation, limit: u32) -> Result<Vec<Said>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT by_bot, text FROM messages
                 WHERE owner = ?1 AND bot = ?2 AND talker = ?3 AND conversation = ?4 ORDER BY id DESC LIMIT ?5",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![c.owner, c.bot, c.talker, c.name, limit], |r| Ok(Said { by_bot: r.get(0)?, text: r.get(1)? }))
            .map_err(db_err)?;
        let mut said = rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?;
        said.reverse();
        Ok(said)
    }

    /// Add a message and the bot's answer to it. They are kept together, so a
    /// conversation always alternates, starting with the person.
    pub fn remember(&self, c: Conversation, message: &str, answer: &str) -> Result<(), String> {
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        for (by_bot, text) in [(false, message), (true, answer)] {
            tx.execute(
                "INSERT INTO messages (owner, bot, talker, conversation, by_bot, text, ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![c.owner, c.bot, c.talker, c.name, by_bot, text, now()],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    /// The owner and name of the bot with this id, if the signed-in user
    /// `me`, with this `email`, may use it. A bot that is closed to them looks
    /// like none.
    pub fn bot_open_to(&self, me: &str, email: &str, id: &str) -> Result<(String, String), String> {
        self.conn
            .query_row(
                "SELECT owner, name FROM bots b WHERE id = ?1 AND (
                   owner = ?2 OR signed_in = 'anyone' OR (signed_in = 'listed' AND EXISTS (
                     SELECT 1 FROM bot_people p WHERE p.owner = b.owner AND p.bot = b.name AND p.email = ?3)))",
                params![id, me, email],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| format!("no bot with id {id} is open to you"))
    }

    /// The owner and name of the bot with this id, if anyone may use it
    /// without signing in.
    pub fn bot_open_to_visitors(&self, id: &str) -> Result<Option<(String, String)>, String> {
        self.conn
            .query_row("SELECT owner, name FROM bots WHERE id = ?1 AND anonymous", params![id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(db_err)
    }

    /// Add a WhatsApp number, or change the name and keys of one the owner
    /// already has. A number belongs to one owner.
    pub fn put_line(&self, owner: &str, number_id: &str, phone: &str, token_key: &str, secret_key: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "INSERT INTO whatsapp (number_id, owner, phone, token_key, secret_key) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(number_id) DO UPDATE SET phone = ?3, token_key = ?4, secret_key = ?5 WHERE owner = ?2",
                params![number_id, owner, phone, token_key, secret_key],
            )
            .map_err(db_err)?;
        if n == 0 { Err("this number is connected in another user's space".into()) } else { Ok(()) }
    }

    pub fn lines(&self, owner: &str) -> Result<Vec<Line>, String> {
        let mut stmt = self.conn.prepare(&format!("{LINE} WHERE w.owner = ?1 ORDER BY w.phone")).map_err(db_err)?;
        let rows = stmt.query_map(params![owner], line_row).map_err(db_err)?;
        let mut lines = rows.collect::<Result<Vec<_>, _>>().map_err(db_err)?;
        for line in &mut lines {
            let mut stmt = self
                .conn
                .prepare("SELECT person FROM whatsapp_people WHERE number_id = ?1 ORDER BY person")
                .map_err(db_err)?;
            let people = stmt.query_map(params![line.number_id], |r| r.get(0)).map_err(db_err)?;
            line.people = people.collect::<Result<_, _>>().map_err(db_err)?;
        }
        Ok(lines)
    }

    /// The number that the bot with this id answers on, for a call that comes
    /// from Meta: whose it is follows from the bot. Without the people.
    pub fn line_of_bot(&self, bot_id: &str) -> Result<Option<Line>, String> {
        self.conn
            .query_row(&format!("{LINE} WHERE w.bot_id = ?1"), params![bot_id], line_row)
            .optional()
            .map_err(db_err)
    }

    /// Choose the bot of a number (`None`: no bot answers there) and the word
    /// Meta must repeat to reach it.
    pub fn set_line_bot(&self, owner: &str, number_id: &str, bot_id: Option<&str>, verify: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE whatsapp SET bot_id = ?3, verify = ?4 WHERE owner = ?1 AND number_id = ?2",
                params![owner, number_id, bot_id, verify],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    /// Choose who may write to a number. `people` replaces the whole list;
    /// who stays on it keeps the user id learned from them.
    pub fn set_line_people(&self, owner: &str, number_id: &str, anyone: bool, people: Option<&[String]>) -> Result<(), String> {
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        let n = tx
            .execute(
                "UPDATE whatsapp SET anyone = ?3 WHERE owner = ?1 AND number_id = ?2",
                params![owner, number_id, anyone],
            )
            .map_err(db_err)?;
        if let Some(people) = people.filter(|_| n > 0) {
            let list = serde_json::to_string(people).map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM whatsapp_people WHERE number_id = ?1 AND person NOT IN (SELECT value FROM json_each(?2))",
                params![number_id, list],
            )
            .map_err(db_err)?;
            tx.execute(
                "INSERT OR IGNORE INTO whatsapp_people (number_id, person) SELECT ?1, value FROM json_each(?2)",
                params![number_id, list],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    pub fn delete_line(&self, owner: &str, number_id: &str) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM whatsapp WHERE owner = ?1 AND number_id = ?2", params![owner, number_id])
            .map(|_| ())
            .map_err(db_err)
    }

    /// Whether this person may write to the number. A listed phone number that
    /// comes with a user id is remembered under both.
    pub fn may_write(&self, number_id: &str, phone: Option<&str>, user_id: Option<&str>) -> Result<bool, String> {
        if let (Some(phone), Some(id)) = (phone, user_id) {
            self.conn
                .execute(
                    "UPDATE whatsapp_people SET user_id = ?3 WHERE number_id = ?1 AND person = ?2",
                    params![number_id, phone, id],
                )
                .map_err(db_err)?;
        }
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM whatsapp WHERE number_id = ?1 AND anyone) OR EXISTS (
                   SELECT 1 FROM whatsapp_people WHERE number_id = ?1 AND (person IN (?2, ?3) OR user_id = ?3))",
                params![number_id, phone, user_id],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    /// Note a WhatsApp message; false if it was here before. Meta repeats a
    /// message for up to 7 days, so older ones are forgotten.
    pub fn first_seen(&self, message_id: &str) -> Result<bool, String> {
        let now = chrono::Utc::now().timestamp();
        self.conn
            .execute("DELETE FROM whatsapp_seen WHERE ts < ?1", params![now - 8 * 24 * 3600])
            .map_err(db_err)?;
        self.conn
            .execute("INSERT OR IGNORE INTO whatsapp_seen (message_id, ts) VALUES (?1, ?2)", params![message_id, now])
            .map(|n| n == 1)
            .map_err(db_err)
    }

    /// Other people's bots that list `email`, the address of user `me`. Bots open to anyone signed in
    /// are not listed: their owner passes on the id.
    pub fn shared_with(&self, me: &str, email: &str) -> Result<Vec<SharedBot>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT b.id, b.name, u.email FROM bot_people p JOIN bots b ON b.owner = p.owner AND b.name = p.bot
                 JOIN users u ON u.id = b.owner
                 WHERE p.email = ?2 AND b.owner != ?1 AND b.signed_in = 'listed' ORDER BY u.email, b.name",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([me, email], |r| Ok(SharedBot { id: r.get(0)?, name: r.get(1)?, owner: r.get(2)? }))
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    fn bot_exists(&self, owner: &str, name: &str) -> Result<bool, String> {
        self.conn
            .query_row("SELECT 1 FROM bots WHERE owner = ?1 AND name = ?2", params![owner, name], |_| Ok(()))
            .optional()
            .map(|r| r.is_some())
            .map_err(db_err)
    }

    /// Add a tool, or replace the one of the same name.
    #[allow(clippy::too_many_arguments)]
    pub fn put_tool(
        &self,
        owner: &str,
        bot: &str,
        name: &str,
        description: &str,
        params: &serde_json::Value,
        source: &str,
        by: &str,
    ) -> Result<(), String> {
        if !self.bot_exists(owner, bot)? {
            return Err(no_bot(bot));
        }
        self.conn
            .execute(
                "INSERT INTO tools (owner, bot, name, description, params, source, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(owner, bot, name) DO UPDATE SET
                   description = ?4, params = ?5, source = ?6, updated_by = ?7, updated_at = ?8",
                params![owner, bot, name, description, params.to_string(), source, by, now()],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn delete_tool(&self, owner: &str, bot: &str, name: &str) -> Result<(), String> {
        let n = self
            .conn
            .execute(
                "DELETE FROM tools WHERE owner = ?1 AND bot = ?2 AND name = ?3",
                params![owner, bot, name],
            )
            .map_err(db_err)?;
        if n == 0 { Err(no_tool(bot, name)) } else { Ok(()) }
    }

    /// A bot's tools, without their source.
    pub fn tools(&self, owner: &str, bot: &str) -> Result<Vec<Tool>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bot, name, description, params, updated_by, updated_at
                 FROM tools WHERE owner = ?1 AND bot = ?2 ORDER BY name",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![owner, bot], |r| {
                Ok(Tool {
                    bot: r.get(0)?,
                    name: r.get(1)?,
                    description: r.get(2)?,
                    params: parse_params(&r.get::<_, String>(3)?),
                    source: None,
                    updated_by: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }

    pub fn tool(&self, owner: &str, bot: &str, name: &str) -> Result<Tool, String> {
        self.conn
            .query_row(
                "SELECT bot, name, description, params, source, updated_by, updated_at
                 FROM tools WHERE owner = ?1 AND bot = ?2 AND name = ?3",
                params![owner, bot, name],
                |r| {
                    Ok(Tool {
                        bot: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        params: parse_params(&r.get::<_, String>(3)?),
                        source: Some(r.get(4)?),
                        updated_by: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| {
                if self.bot_exists(owner, bot).unwrap_or(true) { no_tool(bot, name) } else { no_bot(bot) }
            })
    }

    /// Log an event; a long detail is cut to [`MAX_DETAIL`] bytes.
    pub fn record(&self, owner: &str, caller: &str, op: &str, bot: Option<&str>, ok: bool, detail: &str) {
        let detail = clip(detail, MAX_DETAIL);
        let _ = self.conn.execute(
            "INSERT INTO activity (owner, ts, caller, op, bot, ok, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![owner, now(), caller, op, bot, ok, detail],
        );
    }

    /// Most recent first.
    pub fn activity(&self, owner: &str, bot: Option<&str>, limit: u32) -> Result<Vec<Activity>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT ts, caller, op, bot, ok, detail FROM activity
                 WHERE owner = ?1 AND (?2 IS NULL OR bot = ?2) ORDER BY rowid DESC LIMIT ?3",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![owner, bot, limit], |r| {
                Ok(Activity {
                    ts: r.get(0)?,
                    caller: r.get(1)?,
                    op: r.get(2)?,
                    bot: r.get(3)?,
                    ok: r.get(4)?,
                    detail: r.get(5)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db_err)
    }
}

pub const MAX_DETAIL: usize = 2000;

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let cut = (0..=max).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0);
    format!("{}… ({} bytes)", &s[..cut], s.len())
}

fn parse_params(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or(serde_json::Value::Null)
}

fn no_bot(name: &str) -> String {
    format!("no bot named {name}")
}

fn no_tool(bot: &str, name: &str) -> String {
    format!("bot {bot} has no tool named {name}")
}

#[cfg(test)]
impl Store {
    pub fn add_user(&self, id: &str, email: &str) {
        self.conn.execute("INSERT INTO users (id, email) VALUES (?1, ?2)", [id, email]).unwrap();
    }

    pub fn id_of(&self, email: &str) -> String {
        self.conn.query_row("SELECT id FROM users WHERE email = ?1", [email], |r| r.get(0)).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(byte: &str) -> Option<Vault> {
        Some(Vault::from_hex(&byte.repeat(32)).unwrap())
    }

    #[test]
    fn keys_are_stored_sealed_and_read_back_per_owner() {
        let s = Store::open(":memory:").unwrap().with_vault(vault("ab"));
        assert_eq!(s.put_key("alice", "anthropic", "sk-alice-1111").unwrap(), "1111");
        s.put_key("bob", "anthropic", "sk-bob-2222").unwrap();
        assert_eq!(s.key("alice", "anthropic").unwrap(), "sk-alice-1111");
        assert_eq!(s.key("bob", "anthropic").unwrap(), "sk-bob-2222");
        assert!(s.key("carol", "anthropic").is_err());
        let raw: Vec<u8> = s
            .conn
            .query_row("SELECT sealed FROM keys WHERE owner = 'alice'", [], |r| r.get(0))
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("sk-alice"));
        s.put_key("alice", "anthropic", "sk-alice-3333").unwrap();
        assert_eq!(s.key("alice", "anthropic").unwrap(), "sk-alice-3333");
    }

    #[test]
    fn a_sealed_key_moved_to_another_owner_does_not_open() {
        let s = Store::open(":memory:").unwrap().with_vault(vault("ab"));
        s.put_key("alice", "anthropic", "sk-alice-1111").unwrap();
        s.put_key("bob", "anthropic", "sk-bob-2222").unwrap();
        s.conn
            .execute("UPDATE keys SET sealed = (SELECT sealed FROM keys WHERE owner = 'alice') WHERE owner = 'bob'", [])
            .unwrap();
        assert!(s.key("bob", "anthropic").is_err());
    }

    #[test]
    fn a_different_master_key_cannot_read_stored_keys() {
        let dir = std::env::temp_dir().join(format!("botforge-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.db");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        Store::open(path).unwrap().with_vault(vault("ab")).put_key("alice", "k", "sk-1234").unwrap();
        let err = Store::open(path).unwrap().with_vault(vault("cd")).key("alice", "k").unwrap_err();
        assert!(err.contains("master key"), "{err}");
        assert_eq!(Store::open(path).unwrap().with_vault(vault("ab")).key("alice", "k").unwrap(), "sk-1234");
        assert!(Store::open(path).unwrap().key("alice", "k").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_vault_keys_are_refused() {
        let s = Store::open(":memory:").unwrap();
        assert!(s.put_key("alice", "k", "sk-1234").unwrap_err().contains("master key"));
    }

    #[test]
    fn rotate_reseals_keys_from_the_previous_master_key() {
        let dir = std::env::temp_dir().join(format!("botforge-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.db");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        Store::open(path).unwrap().with_vault(vault("ab")).put_key("alice", "k", "sk-old-sealed-key-1234").unwrap();
        let rotating = Vault::from_hex(&"cd".repeat(32)).unwrap().with_previous(&"ab".repeat(32)).unwrap();
        assert_eq!(Store::open(path).unwrap().with_vault(Some(rotating)).rotate().unwrap(), (1, 0));
        assert_eq!(Store::open(path).unwrap().with_vault(vault("cd")).key("alice", "k").unwrap(), "sk-old-sealed-key-1234");
        assert!(Store::open(path).unwrap().with_vault(vault("ab")).key("alice", "k").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_from_the_first_release_is_migrated_once() {
        let dir = std::env::temp_dir().join(format!("botforge-migrate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bots.db");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        // The bots table as first released: no provider, model or key_name, user_version 0.
        Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE bots (
                   owner        TEXT NOT NULL,
                   name         TEXT NOT NULL,
                   instructions TEXT NOT NULL DEFAULT '',
                   created_at   TEXT NOT NULL,
                   updated_at   TEXT NOT NULL,
                   PRIMARY KEY (owner, name)
                 );
                 INSERT INTO bots VALUES ('alice', 'calculator', 'Does sums.', '2026-12-22', '2026-12-22');",
            )
            .unwrap();
        let s = Store::open(path).unwrap();
        let alice = s.id_of("alice");
        let bot = s.bot(&alice, "calculator").unwrap();
        assert_eq!((bot.instructions.as_str(), bot.provider.as_str()), ("Does sums.", ""));
        assert_eq!((bot.access.signed_in, bot.access.anonymous), (SignedIn::Nobody, false));
        let id = bot.id;
        assert!(id.starts_with("b-") && id.len() == 18, "{id}");
        s.set_model(&alice, "calculator", "openai", "test-model", "work").unwrap();
        drop(s);
        let s = Store::open(path).unwrap();
        let bot = s.bot(&alice, "calculator").unwrap();
        assert_eq!((bot.instructions.as_str(), &bot.id), ("Does sums.", &id));
        assert_eq!((bot.provider.as_str(), bot.model.as_str(), bot.key.as_str()), ("openai", "test-model", "work"));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_users_database_is_in_their_folder() {
        let dir = std::env::temp_dir().join(format!("botforge-folders-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bots.db");
        let query = |sql: &str| {
            let s = Store::open(path.to_str().unwrap()).unwrap();
            let me = s.signed_in("7", "me@example.org").unwrap();
            let session = s.database(&me).session(std::time::Instant::now() + std::time::Duration::from_secs(5)).unwrap();
            let found = session.query(sql, &[]).unwrap();
            session.commit().unwrap();
            (me, found)
        };
        let (me, _) = query("CREATE TABLE notes AS SELECT 'kept' AS text");
        // After a restart it is still there.
        assert_eq!(query("SELECT text FROM notes"), (me.clone(), serde_json::json!([{ "text": "kept" }])));
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let users = dir.join("users");
        assert_eq!((mode(&users), mode(&users.join(&me)), mode(&users.join(&me).join("data.db"))), (0o700, 0o700, 0o600));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Someone who signs in is the same user from then on, whatever their email.
    #[test]
    fn a_user_is_the_account_they_sign_in_with() {
        let s = Store::open(":memory:").unwrap();
        let anna = s.signed_in("7", "anna@example.org").unwrap();
        let parts: Vec<_> = anna.split('-').map(str::len).collect();
        assert_eq!(parts, [8, 4, 4, 4, 12], "{anna}");
        assert!(anna[14..].starts_with('4') && "89ab".contains(&anna[19..20]), "{anna}");
        assert_eq!(s.signed_in("7", "anna@example.org").unwrap(), anna);
        assert_eq!(s.signed_in("7", "anna@example.com").unwrap(), anna);
        assert_eq!(s.id_of("anna@example.com"), anna);
        // Neither a free email nor one that is in use makes you someone else.
        assert_ne!(s.signed_in("8", "anna@example.org").unwrap(), anna);
        assert_ne!(s.signed_in("9", "anna@example.com").unwrap(), anna);
    }

    /// A database as it is before users have ids, with something in every table.
    #[test]
    fn what_belonged_to_an_email_belongs_to_its_user() {
        let dir = std::env::temp_dir().join(format!("botforge-ids-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bots.db");
        let path = path.to_str().unwrap();
        let old = Connection::open(path).unwrap();
        old.execute_batch(SCHEMA).unwrap();
        for step in &MIGRATIONS[..6] {
            old.execute_batch(step).unwrap();
        }
        let sealed = vault("ab").unwrap().seal("me@example.org", "work", "sk-from-before-0123456789").unwrap();
        old.execute("INSERT INTO keys VALUES ('me@example.org', 'work', ?1, '6789', '')", [sealed]).unwrap();
        old.execute_batch(
            "INSERT INTO bots (owner, name, created_at, updated_at, id, signed_in)
               VALUES ('me@example.org', 'helper', '', '', 'b-1', 'listed'), ('ben@example.org', 'helper', '', '', 'b-2', 'nobody');
             INSERT INTO tools VALUES ('me@example.org', 'helper', 'add', '', '{}', 'source', 'me@example.org', '');
             INSERT INTO bot_people VALUES ('me@example.org', 'helper', 'anna@example.org');
             INSERT INTO messages (owner, bot, talker, conversation, by_bot, text, ts)
               VALUES ('me@example.org', 'helper', 'anna@example.org', 'trip', 0, 'from Anna', ''),
                      ('me@example.org', 'helper', 'whatsapp', 'trip', 0, 'from WhatsApp', '');
             INSERT INTO activity (owner, ts, caller, op, ok, detail) VALUES ('me@example.org', '', 'anna@example.org', 'ask_bot', 1, '');
             INSERT INTO whatsapp (number_id, owner, phone, token_key, secret_key, bot_id) VALUES ('1', 'me@example.org', '+1', 't', 's', 'b-1');
             PRAGMA user_version = 6;",
        )
        .unwrap();
        drop(old);

        let s = Store::open(path).unwrap().with_vault(vault("ab"));
        let me = s.signed_in("1", "me@example.org").unwrap();
        let anna = s.signed_in("2", "anna@example.org").unwrap();
        let ben = s.signed_in("3", "ben@example.org").unwrap();
        assert!(me != anna && anna != ben && me.len() == 36, "{me} {anna} {ben}");
        let bot = &s.bots(&me).unwrap()[0];
        assert_eq!((bot.id.as_str(), &bot.tools, &bot.access.people), ("b-1", &vec!["add".into()], &vec!["anna@example.org".into()]));
        assert_eq!(s.bots(&ben).unwrap()[0].id, "b-2");
        assert_eq!(s.lines(&me).unwrap()[0].bot.as_deref(), Some("helper"));
        assert_eq!(s.activity(&me, None, 10).unwrap()[0].caller, "anna@example.org");
        let shared = s.shared_with(&anna, "anna@example.org").unwrap();
        assert_eq!((shared[0].id.as_str(), shared[0].owner.as_str()), ("b-1", "me@example.org"));
        for (talker, text) in [(anna.as_str(), "from Anna"), ("whatsapp", "from WhatsApp")] {
            let said = s.said(Conversation { owner: &me, bot: "helper", talker, name: "trip" }, 9).unwrap();
            assert_eq!(said, [Said { by_bot: false, text: text.into() }]);
        }
        // The key was sealed for the email; it is sealed again for the id, once.
        assert!(s.key(&me, "work").is_err());
        assert_eq!((s.rotate().unwrap(), s.rotate().unwrap()), ((1, 0), (0, 0)));
        assert_eq!(s.key(&me, "work").unwrap(), "sk-from-before-0123456789");
        let broken: i64 = s.conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap();
        assert_eq!(broken, 0);

        // As it was before is kept beside it, for its owner's eyes only.
        let copy = format!("{path}.before-{}", MIGRATIONS.len());
        assert_eq!(std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
        let owner: String = Connection::open(&copy).unwrap().query_row("SELECT owner FROM tools", [], |r| r.get(0)).unwrap();
        assert_eq!(owner, "me@example.org");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_conversation_is_one_persons_and_goes_with_its_bot() {
        let store = Store::open(":memory:").unwrap();
        store.create_bot("me@example.org", "helper", "").unwrap();
        let talk = |talker, name| Conversation { owner: "me@example.org", bot: "helper", talker, name };
        let texts = |c, limit| store.said(c, limit).unwrap().into_iter().map(|s| s.text).collect::<Vec<_>>();
        let anna = talk("anna@example.org", "trip");
        store.remember(anna, "I am Anna.", "Hello Anna.").unwrap();
        store.remember(anna, "Who am I?", "Anna.").unwrap();
        assert_eq!(texts(anna, 10), ["I am Anna.", "Hello Anna.", "Who am I?", "Anna."]);
        assert_eq!(texts(anna, 2), ["Who am I?", "Anna."]);
        // Neither another person nor another conversation sees them.
        assert!(texts(talk("ben@example.org", "trip"), 10).is_empty());
        assert!(texts(talk("anna@example.org", "work"), 10).is_empty());
        store.delete_bot("me@example.org", "helper").unwrap();
        store.create_bot("me@example.org", "helper", "").unwrap();
        assert!(texts(anna, 10).is_empty());
    }
}
