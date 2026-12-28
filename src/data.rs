//! The database of a user: plain SQLite, in a file of its own, which the tools
//! of all their bots share. What is in it, tables included, is up to the
//! tools; only the user gives a bot tools, so a tool is the permission for
//! what it does.
//!
//! Botforge guards the outside: SQL cannot reach another file, end the
//! transaction that makes a call all or nothing, or lift the limits on time
//! and size.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::{Value as Sql, ValueRef};
use rusqlite::{Connection, ErrorCode, params_from_iter};
use serde_json::{Map, Value, json};

const PAGE: u32 = 4096;
const MAX_FILE: u32 = 50 * 1024 * 1024;
/// The most one statement may return, and the longest single value or statement.
const MAX_RESULT: usize = 1024 * 1024;

/// Settings that only look: how the tables are made, and whether the records
/// fit them, which ALTER TABLE checks by itself.
const PRAGMAS: [&str; 8] = [
    "table_info",
    "table_xinfo",
    "table_list",
    "index_list",
    "index_info",
    "foreign_key_list",
    "foreign_key_check",
    "quick_check",
];

fn text(e: rusqlite::Error) -> String {
    match e.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => "time limit reached".into(),
        Some(ErrorCode::DiskFull) => format!("the database is full: at most {MAX_FILE} bytes"),
        Some(ErrorCode::DatabaseBusy) => "the database is busy, try again".into(),
        Some(ErrorCode::AuthorizationForStatementDenied) => {
            "not possible here: other files, settings (PRAGMA) and transactions; each call is one transaction already".into()
        }
        _ => e.to_string(),
    }
}

/// Where a user's database is. The file is made when it is first used.
#[derive(Clone)]
pub struct Database {
    path: PathBuf,
}

impl Database {
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// Start a transaction. Nobody else works with the database until it ends,
    /// and nothing it changes stays without [`Session::commit`].
    pub fn session(&self, deadline: Instant) -> Result<Session, String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)
                .and_then(|()| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)))
                .map_err(|e| format!("cannot make the folder for databases: {e}"))?;
        }
        let conn = Connection::open(&self.path).map_err(text)?;
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot restrict permissions on the database: {e}"))?;
        Session::start(conn, deadline).map_err(text)
    }
}

fn guard(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Attach { .. }
        | AuthAction::Detach { .. }
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::Unknown { .. } => Authorization::Deny,
        AuthAction::Pragma { pragma_name, .. } if !PRAGMAS.contains(&pragma_name.to_ascii_lowercase().as_str()) => Authorization::Deny,
        _ => Authorization::Allow,
    }
}

pub struct Session {
    conn: Connection,
}

impl Session {
    fn start(conn: Connection, deadline: Instant) -> rusqlite::Result<Self> {
        conn.busy_timeout(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)))?;
        conn.pragma_update_and_check(None, "max_page_count", MAX_FILE / PAGE, |_| Ok(()))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        // Not even odd SQL may damage the file itself.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_RESULT as i32)?;
        conn.progress_handler(1000, Some(move || Instant::now() > deadline))?;
        conn.authorizer(Some(guard))?;
        Ok(Self { conn })
    }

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

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    /// Bookkeeping: each entry moves cents from one account to another.
    fn ledger(test: &str) -> World {
        let dir = std::env::temp_dir().join(format!("botforge-data-{test}-{}", std::process::id()));
        let db = Database::at(dir.join("me.db"));
        let s = db.session(soon()).unwrap();
        for sql in [
            "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT",
            "CREATE TABLE ledger (id INTEGER PRIMARY KEY, note TEXT,
               debit INTEGER NOT NULL REFERENCES accounts, credit INTEGER NOT NULL REFERENCES accounts,
               cents INTEGER NOT NULL CHECK (cents > 0)) STRICT",
            "CREATE INDEX ledger_debit ON ledger(debit)",
            "INSERT INTO accounts (name) VALUES ('Bank'), ('Rent')",
        ] {
            s.query(sql, &[]).unwrap();
        }
        s.query("INSERT INTO ledger (note, debit, credit, cents) VALUES (?, ?, ?, ?)", &[json!("January"), json!(2), json!(1), json!(50000)])
            .unwrap();
        s.commit().unwrap();
        World { dir, db }
    }

    fn entries(w: &World) -> i64 {
        w.db.session(soon()).unwrap().query("SELECT count(*) AS n FROM ledger", &[]).unwrap()[0]["n"].as_i64().unwrap()
    }

    #[test]
    fn a_tool_makes_its_own_tables_and_sqlite_keeps_their_rules() {
        let w = ledger("rules");
        let s = w.db.session(soon()).unwrap();
        let joined = "SELECT l.note, d.name AS debit, c.name AS credit, l.cents FROM ledger l
                      JOIN accounts d ON d.id = l.debit JOIN accounts c ON c.id = l.credit";
        assert_eq!(s.query(joined, &[]).unwrap(), json!([{ "note": "January", "debit": "Rent", "credit": "Bank", "cents": 50000 }]));
        assert!(s.query("SELECT d.name, c.name FROM accounts d, accounts c", &[]).unwrap_err().contains("AS"));
        let book = |debit: i64, cents: i64| s.query("INSERT INTO ledger (debit, credit, cents) VALUES (?, 1, ?) RETURNING id", &[json!(debit), json!(cents)]);
        assert!(book(9, 100).unwrap_err().contains("FOREIGN KEY"));
        assert!(book(2, -1).unwrap_err().contains("CHECK"));
        assert_eq!(book(2, 100).unwrap(), json!([{ "id": 2 }]));
        // Tables can be changed and looked at, too.
        s.query("ALTER TABLE ledger ADD COLUMN vat INTEGER", &[]).unwrap();
        let columns = s.query("SELECT name FROM pragma_table_info('ledger')", &[]).unwrap();
        assert_eq!(columns.as_array().unwrap().last(), Some(&json!({ "name": "vat" })));
        s.query("ALTER TABLE ledger RENAME COLUMN note TO text", &[]).unwrap();
        s.query("ALTER TABLE ledger DROP COLUMN text", &[]).unwrap();
        s.query("DROP TABLE ledger", &[]).unwrap();
        s.commit().unwrap();
        assert!(w.db.session(soon()).unwrap().query("SELECT 1 AS a FROM ledger", &[]).unwrap_err().contains("no such table"));
    }

    #[test]
    fn changes_stay_only_with_a_commit() {
        let w = ledger("commit");
        let s = w.db.session(soon()).unwrap();
        s.query("DROP TABLE ledger", &[]).unwrap();
        drop(s);
        assert_eq!(entries(&w), 1);
        // SQL that ends the transaction itself does not get around it.
        let s = w.db.session(soon()).unwrap();
        s.query("INSERT INTO accounts (id, name) VALUES (7, 'x')", &[]).unwrap();
        assert!(s.query("INSERT OR ROLLBACK INTO accounts (id, name) VALUES (7, 'y')", &[]).is_err());
        assert!(s.query("DELETE FROM ledger", &[]).is_err());
        assert!(s.commit().is_err());
    }

    #[test]
    fn sql_cannot_reach_outside_its_database() {
        let w = ledger("outside");
        let other = w.dir.join("other.db");
        let s = w.db.session(soon()).unwrap();
        let attach = format!("ATTACH '{}' AS o", other.display());
        let copy = format!("VACUUM INTO '{}'", other.display());
        for sql in [
            attach.as_str(),
            copy.as_str(),
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT a",
            "PRAGMA max_page_count = 1000000",
            "PRAGMA writable_schema = ON",
            "PRAGMA journal_mode = OFF",
            "PRAGMA temp_store_directory = '/tmp'",
            "DELETE FROM sqlite_schema",
            "SELECT load_extension('x') AS a",
            "DELETE FROM ledger; DELETE FROM accounts",
        ] {
            assert!(s.query(sql, &[]).is_err(), "{sql} was let through");
        }
        assert!(!other.exists());
        s.commit().unwrap();
        assert_eq!(entries(&w), 1);
    }

    #[test]
    fn a_statement_is_bounded() {
        let w = ledger("bounds");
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
    fn a_database_has_a_largest_size() {
        let w = ledger("size");
        let s = w.db.session(Instant::now() + Duration::from_secs(20)).unwrap();
        s.query("CREATE TABLE big (b)", &[]).unwrap();
        let fill = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60)
                    INSERT INTO big SELECT zeroblob(1000000) FROM n";
        assert!(s.query(fill, &[]).unwrap_err().contains("full"));
        drop(s);
        assert_eq!(entries(&w), 1);
    }
}
