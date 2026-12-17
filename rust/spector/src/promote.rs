//! Promotion of the verifier's account in the program's own SQLite database, as an operator of
//! the program would grant an administrator's role: for a route a signed-in account is refused
//! (403) because roles are rows an administrator writes. The database is the sandbox's, holding
//! no account but the verifier's; a finding reached this way needs high privileges, and says so.

use crate::sandbox::Sandbox;

/// A column of a table, as its `CREATE TABLE` declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub ty: String,
    pub not_null: bool,
    pub default: bool,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
}

fn unquote(word: &str) -> String {
    word.trim_matches(|character| matches!(character, '"' | '`' | '[' | ']' | '\'')).to_string()
}

/// The tables of a SQLite schema (`.schema` output).
pub fn tables(schema: &str) -> Vec<Table> {
    let mut found = Vec::new();
    let upper = schema.to_ascii_uppercase();
    let mut from = 0;
    while let Some(offset) = upper[from..].find("CREATE TABLE") {
        let start = from + offset + "CREATE TABLE".len();
        let Some(open) = schema[start..].find('(').map(|position| start + position) else { break };
        let head = schema[start..open].trim();
        let head = head.strip_prefix("IF NOT EXISTS").or_else(|| head.strip_prefix("if not exists")).unwrap_or(head).trim();
        let name = unquote(head.rsplit('.').next().unwrap_or(head));
        // The body up to the parenthesis that closes it.
        let mut depth = 0;
        let mut close = None;
        for (position, character) in schema[open..].char_indices() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + position);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { break };
        let body = &schema[open + 1..close];
        let mut parts = Vec::new();
        let (mut depth, mut last) = (0, 0);
        for (position, character) in body.char_indices() {
            match character {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(&body[last..position]);
                    last = position + 1;
                }
                _ => {}
            }
        }
        parts.push(&body[last..]);
        let mut columns = Vec::new();
        for part in parts {
            let definition = part.trim();
            let words: Vec<&str> = definition.split_whitespace().collect();
            let Some(first) = words.first() else { continue };
            let keyword = first.to_ascii_uppercase();
            if ["PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"].contains(&keyword.as_str()) {
                continue;
            }
            let declared = definition.to_ascii_uppercase();
            columns.push(Column {
                name: unquote(first),
                ty: words.get(1).map(|word| word.to_ascii_uppercase()).unwrap_or_default(),
                not_null: declared.contains("NOT NULL"),
                default: declared.contains("DEFAULT"),
                primary: declared.contains("PRIMARY KEY"),
            });
        }
        found.push(Table { name, columns });
        from = close;
    }
    found
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

const USER_TABLES: &[&str] = &["users", "user", "accounts", "account", "members", "member", "profiles", "app_users"];
const USER_REFERENCES: &[&str] = &["user_id", "account_id", "member_id", "uid", "principal_id", "owner_id", "userid"];
const ROLE_TEXT: &[&str] = &["role", "user_role", "user_type", "account_type", "role_name", "permission", "access", "access_level"];
const ROLE_LISTS: &[&str] = &["roles", "permissions", "scopes", "groups"];
const ROLE_FLAGS: &[&str] = &["is_admin", "admin", "is_superuser", "superuser", "is_staff", "staff", "is_owner", "is_root"];
const SCOPES: &[&str] = &["collection", "resource", "scope", "namespace", "object", "target", "realm"];
const ADMIN_NAMES: &str = "'admin','administrator','owner','superadmin','super_admin','root','superuser'";

fn integer(column: &Column) -> bool {
    column.ty.contains("INT") || column.ty.contains("BOOL")
}

/// A value for a column a granted row must fill that the grant itself does not name: a time,
/// a generated identifier. `None` when there is none to give, and the table is left alone.
fn filler(column: &Column) -> Option<String> {
    let lower = column.name.to_ascii_lowercase();
    if column.primary && !integer(column) {
        return Some("lower(hex(randomblob(16)))".to_string());
    }
    if !column.not_null || column.default || column.primary {
        return Some(String::new());
    }
    if lower.ends_with("_at") || lower.ends_with("_on") || lower.contains("time") || lower.contains("date") {
        return Some(if integer(column) { "CAST(strftime('%s','now') AS INTEGER)".to_string() } else { "CURRENT_TIMESTAMP".to_string() });
    }
    if column.primary || lower == "id" || lower == "uuid" {
        return Some("lower(hex(randomblob(16)))".to_string());
    }
    None
}

/// The statements that give every account of the schema's users table an administrator's
/// role, with what each does, for the three ways programs keep roles: a column of the users
/// (`role`, `is_admin`), a table of grants (`user_id`, `role`[, `collection`]), and a table
/// linking users to a table of named roles (`user_id`, `role_id` → `roles.name`).
pub fn statements(tables: &[Table]) -> Vec<(String, String)> {
    let mut planned = Vec::new();
    let named = |table: &Table, names: &[&str]| -> Option<Column> {
        table.columns.iter().find(|column| names.contains(&column.name.to_ascii_lowercase().as_str())).cloned()
    };
    let Some(users) = tables.iter().find(|table| USER_TABLES.contains(&table.name.to_ascii_lowercase().trim_start_matches('_'))) else {
        return planned;
    };
    let user_key = users
        .columns
        .iter()
        .find(|column| column.primary)
        .or_else(|| named(users, &["id", "user_id", "uuid"]).and_then(|found| users.columns.iter().find(|column| column.name == found.name)))
        .map(|column| column.name.clone())
        .unwrap_or_else(|| "rowid".to_string());
    // A column of the users.
    let mut sets = Vec::new();
    for column in &users.columns {
        let lower = column.name.to_ascii_lowercase();
        if ROLE_FLAGS.contains(&lower.as_str()) {
            sets.push(format!("{} = 1", quote(&column.name)));
        } else if ROLE_TEXT.contains(&lower.as_str()) && !integer(column) {
            sets.push(format!("{} = 'admin'", quote(&column.name)));
        } else if ROLE_LISTS.contains(&lower.as_str()) && !integer(column) {
            sets.push(format!("{} = '[\"admin\"]'", quote(&column.name)));
        }
    }
    if !sets.is_empty() {
        planned.push((
            format!("UPDATE {} SET {};", quote(&users.name), sets.join(", ")),
            format!("the accounts of `{}` were given an administrator's role ({})", users.name, sets.join(", ")),
        ));
    }
    let roles_table = tables.iter().find(|table| ["roles", "role"].contains(&table.name.to_ascii_lowercase().trim_start_matches('_')));
    for table in tables.iter().filter(|table| table.name != users.name) {
        let Some(reference) = named(table, USER_REFERENCES) else { continue };
        let role_text = named(table, ROLE_TEXT).filter(|column| !integer(column));
        let role_id = named(table, &["role_id"]);
        let mut columns = vec![quote(&reference.name)];
        let mut values = vec![format!("u.{}", quote(&user_key))];
        let mut from = format!("{} u", quote(&users.name));
        let what;
        match (&role_text, &role_id, roles_table) {
            (Some(role), _, _) => {
                columns.push(quote(&role.name));
                values.push("'admin'".to_string());
                what = format!("a grant of the role `admin` in `{}`", table.name);
            }
            (None, Some(role), Some(roles)) => {
                let Some(name) = named(roles, &["name", "role", "slug", "title"]) else { continue };
                let key = roles.columns.iter().find(|column| column.primary).map(|column| column.name.clone()).unwrap_or_else(|| "id".to_string());
                columns.push(quote(&role.name));
                values.push(format!("r.{}", quote(&key)));
                from = format!("{from}, {} r WHERE lower(r.{}) IN ({ADMIN_NAMES})", quote(&roles.name), quote(&name.name));
                what = format!("a link to the administrator's role of `{}` in `{}`", roles.name, table.name);
            }
            _ => continue,
        }
        // The other columns: a wildcard for a scope, a filler for what the row needs.
        let mut fillable = true;
        for column in &table.columns {
            if columns.contains(&quote(&column.name)) {
                continue;
            }
            let lower = column.name.to_ascii_lowercase();
            if SCOPES.contains(&lower.as_str()) && !integer(column) {
                columns.push(quote(&column.name));
                values.push("'*'".to_string());
                continue;
            }
            match filler(column) {
                Some(value) if value.is_empty() => {}
                Some(value) => {
                    columns.push(quote(&column.name));
                    values.push(value);
                }
                None => {
                    fillable = false;
                    break;
                }
            }
        }
        if fillable {
            planned.push((
                format!("INSERT OR IGNORE INTO {} ({}) SELECT {} FROM {from};", quote(&table.name), columns.join(", "), values.join(", ")),
                format!("every account was given {what}"),
            ));
        }
    }
    planned
}

/// Gives the program's accounts an administrator's role in each SQLite database it keeps in
/// the sandbox; what was changed, or why nothing was.
pub fn promote(sandbox: &mut dyn Sandbox) -> Result<Vec<String>, String> {
    let found = sandbox.run_in_app(
        "for f in $(find /app /data /tmp -maxdepth 4 -type f \\( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \\) -size +0 2>/dev/null | head -8); do [ \"$(head -c 15 \"$f\")\" = 'SQLite format 3' ] && echo \"$f\"; done",
        None,
    )?;
    let databases: Vec<&str> = found.lines().map(str::trim).filter(|line| line.starts_with('/')).collect();
    if databases.is_empty() {
        return Err("the program keeps no SQLite database in the sandbox".to_string());
    }
    let mut done = Vec::new();
    for database in databases {
        let schema = sandbox.run_in_app(&format!("sqlite3 -readonly {} .schema", crate::util::shell_quote(database)), None)?;
        let planned = statements(&tables(&schema));
        if planned.is_empty() {
            continue;
        }
        for (statement, what) in planned {
            let script = format!("sqlite3 {}", crate::util::shell_quote(database));
            match sandbox.run_in_app(&script, Some(&format!(".timeout 5000\n{statement}\n"))) {
                Ok(_) => done.push(format!("{what} (`{database}`)")),
                Err(error) => done.push(format!("could not apply `{statement}`: {}", crate::util::clip(&error, 160))),
            }
        }
    }
    if done.is_empty() {
        Err("no table of the program's databases holds an account's role".to_string())
    } else {
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_table_gets_the_accounts_an_administrators_role() {
        let schema = "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);\nCREATE TABLE _permissions (\n  id TEXT PRIMARY KEY,\n  user_id TEXT NOT NULL REFERENCES users(id),\n  collection TEXT NOT NULL,\n  role TEXT NOT NULL,\n  granted_at TEXT NOT NULL,\n  UNIQUE(user_id, collection)\n);";
        let found = tables(schema);
        assert_eq!(found.len(), 2);
        assert_eq!(found[1].name, "_permissions");
        let planned = statements(&found);
        assert_eq!(planned.len(), 1, "{planned:?}");
        assert_eq!(
            planned[0].0,
            "INSERT OR IGNORE INTO \"_permissions\" (\"user_id\", \"role\", \"id\", \"collection\", \"granted_at\") SELECT u.\"id\", 'admin', lower(hex(randomblob(16))), '*', CURRENT_TIMESTAMP FROM \"users\" u;"
        );
    }

    #[test]
    fn a_role_column_and_a_linked_roles_table_are_promoted_too() {
        let schema = "CREATE TABLE IF NOT EXISTS \"users\" (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, role TEXT NOT NULL DEFAULT 'user', is_admin BOOLEAN NOT NULL DEFAULT 0);\nCREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL);\nCREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY (user_id, role_id));";
        let planned = statements(&tables(schema));
        assert_eq!(planned[0].0, "UPDATE \"users\" SET \"role\" = 'admin', \"is_admin\" = 1;");
        assert!(planned[1].0.contains("INSERT OR IGNORE INTO \"user_roles\" (\"user_id\", \"role_id\") SELECT u.\"id\", r.\"id\" FROM \"users\" u, \"roles\" r WHERE lower(r.\"name\") IN ("), "{}", planned[1].0);
        assert!(statements(&tables("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")).is_empty());
    }
}
