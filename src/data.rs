//! The database of a user: tables they describe once, with real records that
//! their bots' tools read and change in SQL. Each user has one, in a file of
//! its own, so no query can reach what belongs to another user. All their
//! bots share it: only the user gives a bot tools, so a tool is the permission
//! for what it does.
//!
//! SQL comes from tools and from the user's own Claude, and it works on
//! records only: the tables themselves change through [`Database::define`] and
//! [`Database::delete`].

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rmcp::schemars::{self, JsonSchema};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::{Value as Sql, ValueRef};
use rusqlite::{Connection, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const PAGE: u32 = 4096;
const MAX_FILE: u32 = 50 * 1024 * 1024;
/// The most one query may return, and the longest single value or statement.
const MAX_RESULT: usize = 1024 * 1024;
const MAX_TABLES: usize = 50;
const MAX_FIELDS: usize = 50;
/// How long describing a table waits for tools that are using the database.
const PATIENCE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Text,
    Integer,
    Number,
}

impl Kind {
    fn sql(self) -> &'static str {
        match self {
            Self::Text => "TEXT",
            Self::Integer => "INTEGER",
            Self::Number => "REAL",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// The field's name: lowercase letters, digits and _, starting with a letter (at most 40)
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Whether every record must have it
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Table {
    pub name: String,
    /// Without `id`, which every table has.
    pub fields: Vec<Field>,
    pub records: i64,
}

fn text(e: rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::OperationInterrupted => "time limit reached".into(),
        rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::DiskFull => {
            format!("the database is full: at most {MAX_FILE} bytes")
        }
        rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::DatabaseBusy => {
            "the database is busy, try again".into()
        }
        rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::AuthorizationForStatementDenied => {
            "only records can be read and changed here (SELECT, INSERT, UPDATE, DELETE)".into()
        }
        other => other.to_string(),
    }
}

/// Where a user's database is. Nothing is opened, or made, before it is used.
#[derive(Clone)]
pub struct Database {
    path: PathBuf,
}

impl Database {
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    fn open(&self, patience: Duration) -> Result<Connection, String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)))
                .map_err(|e| format!("cannot make the folder for databases: {e}"))?;
        }
        let conn = Connection::open(&self.path).map_err(text)?;
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot restrict permissions on the database: {e}"))?;
        conn.busy_timeout(patience).map_err(text)?;
        conn.pragma_update_and_check(None, "max_page_count", MAX_FILE / PAGE, |_| Ok(())).map_err(text)?;
        Ok(conn)
    }

    pub fn tables(&self) -> Result<Vec<Table>, String> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        tables(&self.open(PATIENCE)?).map_err(text)
    }

    /// Make a table, or add fields to one: what it has already must be named
    /// again unchanged, so that no record is lost by leaving a field out.
    pub fn define(&self, name: &str, fields: &[Field]) -> Result<Table, String> {
        if name.starts_with("sqlite_") {
            return Err("a table's name cannot start with sqlite_".into());
        }
        if fields.is_empty() || fields.len() > MAX_FIELDS {
            return Err(format!("a table has 1 to {MAX_FIELDS} fields"));
        }
        for (i, field) in fields.iter().enumerate() {
            if field.name == "id" {
                return Err("every table has the field id already: a number that names the record".into());
            }
            if fields[..i].iter().any(|f| f.name == field.name) {
                return Err(format!("the field {} is there twice", field.name));
            }
        }
        let mut conn = self.open(PATIENCE)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(text)?;
        let now = tables(&tx).map_err(text)?;
        let sql = match now.iter().find(|t| t.name == name) {
            None if now.len() >= MAX_TABLES => return Err(format!("at most {MAX_TABLES} tables")),
            None => {
                let columns: Vec<String> = fields.iter().map(column).collect();
                format!("CREATE TABLE \"{name}\" (id INTEGER PRIMARY KEY, {}) STRICT", columns.join(", "))
            }
            Some(table) => {
                if let Some(old) = table.fields.iter().find(|f| !fields.contains(f)) {
                    return Err(format!(
                        "{name} has the field {}, which cannot be changed or left out: {}",
                        old.name,
                        serde_json::to_string(old).unwrap_or_default()
                    ));
                }
                let new: Vec<&Field> = fields.iter().filter(|f| !table.fields.contains(f)).collect();
                if let Some(field) = new.iter().find(|f| f.required) {
                    return Err(format!("the new field {} cannot be required: older records do not have it", field.name));
                }
                new.iter().map(|f| format!("ALTER TABLE \"{name}\" ADD COLUMN {};", column(f))).collect()
            }
        };
        tx.execute_batch(&sql).map_err(text)?;
        tx.commit().map_err(text)?;
        tables(&conn).map_err(text)?.into_iter().find(|t| t.name == name).ok_or_else(|| no_table(name))
    }

    /// Delete a table with all its records; returns how many there were.
    pub fn delete(&self, name: &str) -> Result<i64, String> {
        let table = self.tables()?.into_iter().find(|t| t.name == name).ok_or_else(|| no_table(name))?;
        self.open(PATIENCE)?.execute_batch(&format!("DROP TABLE \"{name}\"")).map_err(text)?;
        Ok(table.records)
    }

    /// Start working with the records. Nobody else changes them until the
    /// session ends, and nothing it changes stays without [`Session::commit`].
    pub fn session(&self, deadline: Instant) -> Result<Session, String> {
        let conn = self.open(deadline.saturating_duration_since(Instant::now()))?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(text)?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_RESULT as i32).map_err(text)?;
        conn.progress_handler(1000, Some(move || Instant::now() > deadline)).map_err(text)?;
        conn.authorizer(Some(records_only)).map_err(text)?;
        Ok(Session { conn })
    }
}

fn column(field: &Field) -> String {
    let required = if field.required { " NOT NULL" } else { "" };
    format!("\"{}\" {}{required}", field.name, field.kind.sql())
}

fn no_table(name: &str) -> String {
    format!("no table named {name}")
}

fn tables(conn: &Connection) -> rusqlite::Result<Vec<Table>> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")?;
    let names = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
    names
        .into_iter()
        .map(|name| {
            let mut stmt = conn.prepare("SELECT name, type, \"notnull\" FROM pragma_table_info(?1) WHERE name != 'id' ORDER BY cid")?;
            let fields = stmt.query_map([&name], |r| {
                let kind = match r.get::<_, String>(1)?.as_str() {
                    "INTEGER" => Kind::Integer,
                    "REAL" => Kind::Number,
                    _ => Kind::Text,
                };
                Ok(Field { name: r.get(0)?, kind, required: r.get(2)? })
            })?;
            let fields = fields.collect::<rusqlite::Result<_>>()?;
            let records = conn.query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |r| r.get(0))?;
            Ok(Table { name, fields, records })
        })
        .collect()
}

/// Records may be read and changed; everything else SQL can do is refused:
/// changing tables, settings, transactions, and opening other files.
fn records_only(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Function { .. } | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. } | AuthAction::Delete { table_name }
            if !table_name.starts_with("sqlite_") =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

pub struct Session {
    conn: Connection,
}

impl Session {
    /// Run one statement with its `?` filled in, and return its records.
    pub fn query(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        let outcome = self.records(sql, params);
        // Some errors, and INSERT OR ROLLBACK, end the transaction: what comes
        // after would no longer be all or nothing.
        if self.conn.is_autocommit() {
            return Err(outcome.err().unwrap_or_else(|| "the changes were rolled back".into()));
        }
        outcome
    }

    fn records(&self, sql: &str, params: &[Value]) -> Result<Value, String> {
        let params = params.iter().map(to_sql).collect::<Result<Vec<_>, _>>()?;
        let mut stmt = self.conn.prepare(sql).map_err(text)?;
        let names: Vec<String> = stmt.column_names().into_iter().map(str::to_string).collect();
        if let Some((_, twice)) = names.iter().enumerate().find(|(i, n)| names[..*i].contains(n)) {
            return Err(format!("two columns are named {twice}: name one of them differently with AS"));
        }
        let mut rows = stmt.query(params_from_iter(params)).map_err(text)?;
        let (mut found, mut size) = (Vec::new(), 0);
        while let Some(row) = rows.next().map_err(text)? {
            let mut record = Map::new();
            for (i, name) in names.iter().enumerate() {
                let value = match row.get_ref(i).map_err(text)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(n) => json!(n),
                    ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                    ValueRef::Blob(_) => return Err(format!("{name} is binary data, which cannot be returned")),
                };
                size += name.len() + value.as_str().map_or(8, str::len);
                record.insert(name.clone(), value);
            }
            if size > MAX_RESULT {
                return Err(format!("the result is over {MAX_RESULT} bytes: ask for less, for example with LIMIT"));
            }
            found.push(Value::Object(record));
        }
        Ok(Value::Array(found))
    }

    /// Keep what was changed.
    pub fn commit(self) -> Result<(), String> {
        if self.conn.is_autocommit() {
            return Err("the changes were rolled back".into());
        }
        self.conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>).map_err(text)?;
        self.conn.progress_handler(0, None::<fn() -> bool>).map_err(text)?;
        self.conn.execute_batch("COMMIT").map_err(text)
    }
}

fn to_sql(v: &Value) -> Result<Sql, String> {
    Ok(match v {
        Value::Null => Sql::Null,
        Value::Bool(b) => Sql::Integer(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Sql::Integer(i),
            None => Sql::Real(n.as_f64().ok_or("a number is too large")?),
        },
        Value::String(s) => Sql::Text(s.clone()),
        _ => return Err("a value for ? must be text, a number, true, false or nothing".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct World {
        dir: PathBuf,
        db: Database,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn field(name: &str, kind: Kind, required: bool) -> Field {
        Field { name: name.into(), kind, required }
    }

    /// A phone book: contacts, some of them in a group.
    fn phone_book(test: &str) -> World {
        let dir = std::env::temp_dir().join(format!("botforge-data-{test}-{}", std::process::id()));
        let db = Database::at(dir.join("me.db"));
        db.define("groups", &[field("name", Kind::Text, true)]).unwrap();
        db.define("contacts", &[field("name", Kind::Text, true), field("phone", Kind::Text, true), field("group_id", Kind::Integer, false)])
            .unwrap();
        let s = db.session(soon()).unwrap();
        s.query("INSERT INTO groups (name) VALUES ('Family')", &[]).unwrap();
        s.query("INSERT INTO contacts (name, phone, group_id) VALUES (?, ?, ?), ('Ben', '+2', NULL)", &[json!("Anna"), json!("+1"), json!(1)])
            .unwrap();
        s.commit().unwrap();
        World { dir, db }
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn tables_can_be_joined() {
        let w = phone_book("join");
        let s = w.db.session(soon()).unwrap();
        let sql = "SELECT c.name, c.phone, g.name AS grp FROM contacts c LEFT JOIN groups g ON g.id = c.group_id ORDER BY c.name";
        assert_eq!(
            s.query(sql, &[]).unwrap(),
            json!([{ "name": "Anna", "phone": "+1", "grp": "Family" }, { "name": "Ben", "phone": "+2", "grp": null }])
        );
        assert!(s.query("SELECT c.name, g.name FROM contacts c, groups g", &[]).unwrap_err().contains("AS"));
    }

    #[test]
    fn records_must_fit_their_table() {
        let w = phone_book("fit");
        let s = w.db.session(soon()).unwrap();
        assert!(s.query("INSERT INTO contacts (name) VALUES ('Carl')", &[]).unwrap_err().contains("contacts.phone"));
        assert!(s.query("UPDATE contacts SET group_id = 'none'", &[]).is_err());
        let added = s.query("INSERT INTO contacts (name, phone) VALUES (?, ?) RETURNING id", &[json!("Carl"), json!("+3")]);
        assert_eq!(added.unwrap(), json!([{ "id": 3 }]));
    }

    #[test]
    fn changes_stay_only_with_a_commit() {
        let w = phone_book("commit");
        w.db.session(soon()).unwrap().query("DELETE FROM contacts", &[]).unwrap();
        assert_eq!(w.db.tables().unwrap()[0].records, 2);
        let s = w.db.session(soon()).unwrap();
        s.query("DELETE FROM contacts WHERE name = 'Ben'", &[]).unwrap();
        s.commit().unwrap();
        assert_eq!(w.db.tables().unwrap()[0].records, 1);
        // SQL that ends the transaction itself does not get around it.
        let s = w.db.session(soon()).unwrap();
        s.query("INSERT INTO groups (id, name) VALUES (7, 'x')", &[]).unwrap();
        assert!(s.query("INSERT OR ROLLBACK INTO groups (id, name) VALUES (7, 'y')", &[]).is_err());
        assert!(s.query("DELETE FROM contacts", &[]).is_err());
        assert!(s.commit().is_err());
    }

    #[test]
    fn sql_reaches_records_and_nothing_else() {
        let w = phone_book("only");
        let other = w.dir.join("other.db");
        let s = w.db.session(soon()).unwrap();
        let attach = format!("ATTACH '{}' AS o", other.display());
        for sql in [
            "DROP TABLE contacts",
            "CREATE TABLE t (a)",
            "CREATE TEMP TABLE t (a)",
            "ALTER TABLE contacts ADD COLUMN a",
            "PRAGMA max_page_count = 1000000",
            "COMMIT",
            "VACUUM",
            "DELETE FROM sqlite_schema",
            attach.as_str(),
            "DELETE FROM groups; DELETE FROM contacts",
        ] {
            assert!(s.query(sql, &[]).is_err(), "{sql} was let through");
        }
        assert!(!other.exists());
        s.commit().unwrap();
        assert_eq!(w.db.tables().unwrap().iter().map(|t| t.records).collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn a_query_is_bounded() {
        let w = phone_book("bounds");
        let endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)";
        let s = w.db.session(soon()).unwrap();
        assert!(s.query(&format!("{endless} SELECT i, 'some text' AS t FROM n"), &[]).unwrap_err().contains("LIMIT"));
        assert!(s.query("SELECT randomblob(100000000) IS NULL AS a", &[]).is_err());
        drop(s);
        let started = Instant::now();
        let s = w.db.session(started + Duration::from_millis(200)).unwrap();
        assert!(s.query(&format!("{endless} SELECT max(i) AS m FROM n"), &[]).unwrap_err().contains("time limit"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_table_can_grow_but_loses_nothing() {
        let w = phone_book("grow");
        let old = w.db.tables().unwrap().remove(0);
        let with = |f: Field| [old.fields.clone(), vec![f]].concat();
        assert!(w.db.define("contacts", &with(field("mail", Kind::Text, true))).unwrap_err().contains("cannot be required"));
        assert!(w.db.define("contacts", &old.fields[..1]).unwrap_err().contains("left out"));
        let table = w.db.define("contacts", &with(field("note", Kind::Text, false))).unwrap();
        assert_eq!((table.fields.len(), table.records), (4, 2));
        assert!(w.db.define("t", &[field("id", Kind::Text, false)]).is_err());
        assert_eq!(w.db.delete("contacts").unwrap(), 2);
        assert!(w.db.delete("contacts").unwrap_err().contains("no table"));
    }
}
