//! Promotion of the verifier's account in the program's own database, as an operator of the
//! program would grant an administrator's role: for a route a signed-in account is refused
//! (403) because roles are rows an administrator writes. The database is the sandbox's: a
//! SQLite file the program keeps, or the PostgreSQL or MySQL service the sandbox runs beside
//! it, holding no account but the verifier's. A role the schema spells out (an enum, a `CHECK`)
//! is one of several: each is a promotion of its own, tried in turn by the caller, the likeliest
//! first. A finding reached this way needs high privileges, and says so.

use crate::sandbox::services::Service;
use crate::sandbox::Sandbox;

/// A column of a table, as its schema declares it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    /// Its type, upper-cased: `TEXT`, `INTEGER`, `BOOLEAN`, `ENUM`, `ARRAY`, `UUID`.
    pub ty: String,
    pub not_null: bool,
    pub default: bool,
    pub primary: bool,
    /// The values it may hold, in their declared order: an enum's labels, the list a `CHECK`
    /// allows. Empty for free text.
    pub labels: Vec<String>,
    /// The type a value written to it is cast to (a PostgreSQL enum, an array of one).
    pub cast: Option<String>,
    /// Of `labels`, those the program's accounts hold now (its default before they are read):
    /// the role that was refused.
    pub held: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    /// The schema (PostgreSQL) or the database (MySQL) holding it; none in SQLite.
    pub schema: Option<String>,
    pub name: String,
    pub columns: Vec<Column>,
}

/// The SQL a database speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
    Mysql,
}

impl Dialect {
    /// The database's name, for a reader.
    pub fn name(self) -> &'static str {
        match self {
            Dialect::Sqlite => "SQLite",
            Dialect::Postgres => "PostgreSQL",
            Dialect::Mysql => "MySQL",
        }
    }

    fn ident(self, name: &str) -> String {
        match self {
            Dialect::Mysql => format!("`{}`", name.replace('`', "``")),
            _ => format!("\"{}\"", name.replace('"', "\"\"")),
        }
    }

    fn literal(self, value: &str) -> String {
        let quoted = value.replace('\'', "''");
        match self {
            Dialect::Mysql => format!("'{}'", quoted.replace('\\', "\\\\")),
            _ => format!("'{quoted}'"),
        }
    }

    /// A table's name as a statement writes it: in its schema, when it has one.
    fn table(self, table: &Table) -> String {
        match &table.schema {
            Some(schema) => format!("{}.{}", self.ident(schema), self.ident(&table.name)),
            None => self.ident(&table.name),
        }
    }

    /// A random identifier for a column a granted row must fill.
    fn random(self, column: &Column) -> String {
        match self {
            Dialect::Sqlite => "lower(hex(randomblob(16)))".to_string(),
            Dialect::Postgres if column.ty == "UUID" => "gen_random_uuid()".to_string(),
            Dialect::Postgres => "md5(random()::text)".to_string(),
            Dialect::Mysql => "UUID()".to_string(),
        }
    }

    /// The time now, as seconds for an integer column.
    fn now(self, column: &Column) -> String {
        match (self, integer(column)) {
            (Dialect::Sqlite, true) => "CAST(strftime('%s','now') AS INTEGER)".to_string(),
            (Dialect::Postgres, true) => "CAST(extract(epoch FROM now()) AS bigint)".to_string(),
            (Dialect::Mysql, true) => "UNIX_TIMESTAMP()".to_string(),
            (_, false) => "CURRENT_TIMESTAMP".to_string(),
        }
    }
}

fn unquote(word: &str) -> String {
    word.trim_matches(|character| matches!(character, '"' | '`' | '[' | ']' | '\'')).to_string()
}

/// The single-quoted literals of a definition, in order (`''` is a quote), and the definition
/// with each literal emptied.
fn literals(definition: &str) -> (Vec<String>, String) {
    let (mut found, mut bare) = (Vec::new(), String::new());
    let mut characters = definition.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\'' {
            bare.push(character);
            continue;
        }
        let mut literal = String::new();
        while let Some(inner) = characters.next() {
            if inner == '\'' {
                if characters.peek() == Some(&'\'') {
                    characters.next();
                    literal.push('\'');
                    continue;
                }
                break;
            }
            literal.push(inner);
        }
        bare.push_str("''");
        found.push(literal);
    }
    (found, bare)
}

/// Whether `text` names `name` as a whole identifier (quoted or not), whatever its case.
fn mentions(text: &str, name: &str) -> bool {
    let (text, name) = (text.to_ascii_lowercase(), name.to_ascii_lowercase());
    let word = |character: Option<char>| character.is_some_and(|character| character.is_ascii_alphanumeric() || character == '_');
    text.match_indices(&name).any(|(at, _)| !word(text[..at].chars().next_back()) && !word(text[at + name.len()..].chars().next()))
}

/// The values a `CHECK` lets one of `columns` hold (`role IN ('admin', 'user')`, PostgreSQL's
/// `(role)::text = ANY (ARRAY['admin'::text, 'user'::text])`), and that column: one it alone
/// names.
fn check_labels(definition: &str, columns: &[&str]) -> Option<(String, Vec<String>)> {
    let (found, bare) = literals(definition);
    let upper = bare.to_ascii_uppercase();
    if !(upper.contains(" IN ") || upper.contains(" IN(") || upper.contains("= ANY")) {
        return None;
    }
    let named: Vec<&&str> = columns.iter().filter(|column| mentions(&bare, column)).collect();
    let [column] = named.as_slice() else { return None };
    let mut labels: Vec<String> = Vec::new();
    for literal in found {
        if !literal.is_empty() && !labels.contains(&literal) {
            labels.push(literal);
        }
    }
    (!labels.is_empty()).then(|| ((**column).to_string(), labels))
}

/// Gives the columns a table-wide `CHECK` constrains the values it allows.
fn constrain(table: &mut Table, definition: &str) {
    let names: Vec<&str> = table.columns.iter().filter(|column| !integer(column)).map(|column| column.name.as_str()).collect();
    if let Some((name, labels)) = check_labels(definition, &names) {
        if let Some(column) = table.columns.iter_mut().find(|column| column.name == name && column.labels.is_empty()) {
            column.labels = labels;
        }
    }
}

/// A column's default is the role its accounts hold only when it is one of its labels.
fn settle(table: &mut Table) {
    for Column { labels, held, .. } in table.columns.iter_mut() {
        held.retain(|value| labels.contains(value));
    }
}

/// The text from the first parenthesis of `text` to the one that closes it.
fn parenthesized(text: &str) -> Option<&str> {
    let open = text.find('(')?;
    let mut depth = 0;
    for (position, character) in text[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open..=open + position]);
                }
            }
            _ => {}
        }
    }
    None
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
        let mut table = Table { schema: None, name, columns: Vec::new() };
        let mut checks = Vec::new();
        for part in parts {
            let definition = part.trim();
            let words: Vec<&str> = definition.split_whitespace().collect();
            let Some(first) = words.first() else { continue };
            // `UNIQUE(user_id, collection)`, `CHECK(...)`: a constraint, not a column.
            let keyword = first.split('(').next().unwrap_or_default().to_ascii_uppercase();
            if keyword == "CHECK" || (keyword == "CONSTRAINT" && definition.to_ascii_uppercase().contains("CHECK")) {
                checks.push(definition);
            }
            if ["PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"].contains(&keyword.as_str()) {
                continue;
            }
            let declared = definition.to_ascii_uppercase();
            let mut column = Column {
                name: unquote(first),
                ty: words.get(1).map(|word| word.to_ascii_uppercase()).unwrap_or_default(),
                not_null: declared.contains("NOT NULL"),
                default: declared.contains("DEFAULT"),
                primary: declared.contains("PRIMARY KEY"),
                ..Column::default()
            };
            if let Some(check) = declared.find("CHECK").and_then(|at| parenthesized(&definition[at..])).filter(|_| !integer(&column)) {
                if let Some((_, labels)) = check_labels(check, &[column.name.as_str()]) {
                    column.labels = labels;
                }
            }
            if let Some(at) = declared.find("DEFAULT") {
                let value = definition[at + "DEFAULT".len()..].trim_start();
                if value.starts_with('\'') {
                    column.held = literals(value).0.into_iter().take(1).collect();
                }
            }
            table.columns.push(column);
        }
        for check in checks {
            constrain(&mut table, check);
        }
        settle(&mut table);
        found.push(table);
        from = close;
    }
    found
}

/// The rows of a client's tab-separated output (`psql -At`, `mysql -NB`), with MySQL's escapes
/// read back.
fn rows(output: &str, dialect: Dialect) -> Vec<Vec<String>> {
    let unescape = |field: &str| -> String {
        if dialect != Dialect::Mysql {
            return field.to_string();
        }
        let mut read = String::new();
        let mut characters = field.chars();
        while let Some(character) = characters.next() {
            if character != '\\' {
                read.push(character);
                continue;
            }
            match characters.next() {
                Some('t') => read.push('\t'),
                Some('n') => read.push('\n'),
                Some('0') => read.push('\0'),
                Some(other) => read.push(other),
                None => read.push('\\'),
            }
        }
        read
    };
    output.lines().filter(|line| !line.trim().is_empty()).map(|line| line.split('\t').map(unescape).collect()).collect()
}

/// The query that reads a service's schema: a row per column (`C`, schema, table, column,
/// type, detail, nullable, has a default, its default, primary key), a row per enum label in
/// its order (`E`, schema, type, label) and, in PostgreSQL, a row per `CHECK` (`K`, schema,
/// table, definition). MySQL's `CHECK`s are `CHECK_QUERY`, apart: a server without them fails it.
pub fn schema_query(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Postgres => {
            "SELECT 'C', c.table_schema, c.table_name, c.column_name, upper(c.data_type), c.udt_name, c.is_nullable, \
             (c.column_default IS NOT NULL OR c.is_identity = 'YES' OR c.is_generated <> 'NEVER')::int, coalesce(c.column_default, ''), \
             (EXISTS (SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k \
             ON k.constraint_schema = tc.constraint_schema AND k.constraint_name = tc.constraint_name \
             WHERE tc.constraint_type = 'PRIMARY KEY' AND k.table_schema = c.table_schema AND k.table_name = c.table_name AND k.column_name = c.column_name))::int \
             FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name \
             WHERE t.table_type = 'BASE TABLE' AND c.table_schema NOT IN ('pg_catalog', 'information_schema') \
             ORDER BY c.table_schema, c.table_name, c.ordinal_position;\n\
             SELECT 'E', n.nspname, t.typname, e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid \
             JOIN pg_namespace n ON n.oid = t.typnamespace ORDER BY n.nspname, t.typname, e.enumsortorder;\n\
             SELECT 'K', n.nspname, c.relname, pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE k.contype = 'c' AND n.nspname NOT IN ('pg_catalog', 'information_schema');\n"
        }
        Dialect::Mysql => {
            "SELECT 'C', c.TABLE_SCHEMA, c.TABLE_NAME, c.COLUMN_NAME, UPPER(c.DATA_TYPE), c.COLUMN_TYPE, c.IS_NULLABLE, \
             (c.COLUMN_DEFAULT IS NOT NULL OR c.EXTRA LIKE '%auto_increment%' OR c.EXTRA LIKE '%GENERATED%'), IFNULL(c.COLUMN_DEFAULT, ''), \
             (c.COLUMN_KEY = 'PRI') FROM information_schema.COLUMNS c JOIN information_schema.TABLES t \
             ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME \
             WHERE t.TABLE_TYPE = 'BASE TABLE' AND c.TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') \
             ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION;\n"
        }
        Dialect::Sqlite => "",
    }
}

/// MySQL's `CHECK`s (8.0.16 on), as `schema_query`'s `K` rows.
pub const CHECK_QUERY: &str = "SELECT 'K', tc.TABLE_SCHEMA, tc.TABLE_NAME, cc.CHECK_CLAUSE FROM information_schema.TABLE_CONSTRAINTS tc \
     JOIN information_schema.CHECK_CONSTRAINTS cc ON cc.CONSTRAINT_SCHEMA = tc.CONSTRAINT_SCHEMA AND cc.CONSTRAINT_NAME = tc.CONSTRAINT_NAME \
     WHERE tc.CONSTRAINT_TYPE = 'CHECK';\n";

/// The labels of a MySQL `enum('a','b')` or `set('a','b')` column type.
fn type_labels(column_type: &str) -> Vec<String> {
    let lower = column_type.trim().to_ascii_lowercase();
    if !(lower.starts_with("enum(") || lower.starts_with("set(")) {
        return Vec::new();
    }
    literals(column_type).0
}

/// The tables of a PostgreSQL or MySQL schema, from what `schema_query` (and `CHECK_QUERY`)
/// printed: enum columns carry their labels in their declared order, a column a `CHECK` limits
/// to a list carries that list, and a role's default is the role held until one is read.
pub fn service_tables(output: &str, dialect: Dialect) -> Vec<Table> {
    let rows = rows(output, dialect);
    // PostgreSQL's enums: type → (schema, labels in their sort order).
    let mut enums: Vec<(String, String, Vec<String>)> = Vec::new();
    for row in rows.iter().filter(|row| row.len() >= 4 && row[0] == "E") {
        match enums.iter_mut().find(|(_, name, _)| *name == row[2]) {
            Some((_, _, labels)) => labels.push(row[3].clone()),
            None => enums.push((row[1].clone(), row[2].clone(), vec![row[3].clone()])),
        }
    }
    let mut found: Vec<Table> = Vec::new();
    for row in rows.iter().filter(|row| row.len() >= 10 && row[0] == "C") {
        let (schema, table, name, data_type, detail) = (&row[1], &row[2], &row[3], row[4].to_ascii_uppercase(), &row[5]);
        let mut column = Column {
            name: name.clone(),
            ty: data_type.clone(),
            not_null: row[6].eq_ignore_ascii_case("NO"),
            default: row[7].trim() == "1" || row[7].trim().eq_ignore_ascii_case("t"),
            primary: row[9].trim() == "1" || row[9].trim().eq_ignore_ascii_case("t"),
            ..Column::default()
        };
        match dialect {
            Dialect::Postgres => {
                let element = detail.strip_prefix('_').filter(|_| data_type == "ARRAY").unwrap_or(detail.as_str());
                if let Some((namespace, type_name, labels)) = enums.iter().find(|(_, type_name, _)| type_name == element) {
                    let cast = format!("{}.{}", Dialect::Postgres.ident(namespace), Dialect::Postgres.ident(type_name));
                    column.labels = labels.clone();
                    if data_type == "ARRAY" {
                        column.cast = Some(format!("{cast}[]"));
                    } else {
                        column.ty = "ENUM".to_string();
                        column.cast = Some(cast);
                    }
                }
                // `'Customer'::userrole`
                column.held = literals(&row[8]).0.into_iter().take(1).collect();
            }
            _ => {
                column.labels = type_labels(detail);
                if column.ty == "TINYINT" && detail.to_ascii_lowercase().starts_with("tinyint(1)") {
                    column.ty = "BOOLEAN".to_string();
                }
                column.held = vec![row[8].clone()];
            }
        }
        match found.iter_mut().find(|known| known.schema.as_deref() == Some(schema.as_str()) && known.name == *table) {
            Some(known) => known.columns.push(column),
            None => found.push(Table { schema: Some(schema.clone()), name: table.clone(), columns: vec![column] }),
        }
    }
    for row in rows.iter().filter(|row| row.len() >= 4 && row[0] == "K") {
        // MySQL writes a clause's quotes escaped (`_utf8mb4\'admin\'`).
        let definition = row[3..].join("\t").replace("\\'", "'");
        if let Some(table) = found.iter_mut().find(|table| table.schema.as_deref() == Some(row[1].as_str()) && table.name == row[2]) {
            constrain(table, &definition);
        }
    }
    found.iter_mut().for_each(settle);
    found
}

const USER_TABLES: &[&str] = &["users", "user", "accounts", "account", "members", "member", "profiles", "app_users"];
const USER_REFERENCES: &[&str] = &["user_id", "account_id", "member_id", "uid", "principal_id", "owner_id", "userid"];
const ROLE_TEXT: &[&str] = &["role", "user_role", "user_type", "account_type", "role_name", "permission", "access", "access_level"];
const ROLE_LISTS: &[&str] = &["roles", "permissions", "scopes", "groups"];
const ROLE_FLAGS: &[&str] = &["is_admin", "admin", "is_superuser", "superuser", "is_staff", "staff", "is_owner", "is_root"];
const SCOPES: &[&str] = &["collection", "resource", "scope", "namespace", "object", "target", "realm"];
const ADMIN_NAMES: &str = "'admin','administrator','owner','superadmin','super_admin','root','superuser'";
/// The words of a label that say it is an administrator's, the likeliest first.
const ADMIN_WORDS: &[&str] = &["admin", "administrator", "superadmin", "owner", "superuser", "super", "root", "manager", "staff"];
/// The values a free-text role is given, in turn.
const FREE_TEXT: &[&str] = &["admin", "ADMIN", "administrator"];
/// The most values a role is tried with: each is an attack again.
pub const MAX_VALUES: usize = 4;

fn integer(column: &Column) -> bool {
    column.ty.contains("INT") || column.ty.contains("BOOL")
}

/// How likely a role's label is an administrator's: its rank in `ADMIN_WORDS`, `None` for one
/// that names none.
fn admin_rank(label: &str) -> Option<usize> {
    let lower = label.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|character: char| !character.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).collect();
    ADMIN_WORDS.iter().position(|word| words.contains(word)).or_else(|| lower.contains("admin").then_some(0))
}

/// The values a role column is given, one promotion each, the likeliest first and at most
/// `MAX_VALUES`. Free text: `admin`, `ADMIN`, `administrator`. A role the schema spells out (an
/// enum, a `CHECK`): its labels that name an administrator first, then the others from both
/// ends of their declaration, since programs declare their roles from the highest down or from
/// the lowest up: the end away from the role the account holds first (it is the lowest), the
/// last first when that is not known. The role the account holds was refused: never again.
fn role_values(column: &Column) -> Vec<String> {
    if column.labels.is_empty() {
        return FREE_TEXT.iter().map(|value| (*value).to_string()).collect();
    }
    // Every label held (accounts of every role): which one the verifier's holds is not known.
    let all_held = column.held.len() > 1 && column.labels.iter().all(|label| column.held.contains(label));
    let fresh: Vec<(usize, &String)> = column.labels.iter().enumerate().filter(|(_, label)| all_held || !column.held.contains(label)).collect();
    let mut admin: Vec<(usize, usize, String)> =
        fresh.iter().filter_map(|(at, label)| admin_rank(label).map(|rank| (rank, *at, (*label).clone()))).collect();
    admin.sort();
    let mut others: Vec<String> = fresh.iter().filter(|(_, label)| admin_rank(label).is_none()).map(|(_, label)| (*label).clone()).collect();
    let held_at = column.labels.iter().position(|label| column.held.contains(label));
    if !held_at.is_some_and(|at| at * 2 >= column.labels.len()) {
        others.reverse();
    }
    if others.len() > 2 {
        let other_end = others.pop().unwrap_or_default();
        others.insert(1, other_end);
    }
    let mut values: Vec<String> = admin.into_iter().map(|(_, _, label)| label).collect();
    values.extend(others);
    values.truncate(MAX_VALUES);
    values
}

/// A role value as `column` takes it: in an array (`{"Chef"}`), in a JSON list (`["admin"]`)
/// for a list kept as text, cast to its enum.
fn role_literal(column: &Column, value: &str, dialect: Dialect, list: bool) -> String {
    let literal = if column.ty == "ARRAY" {
        dialect.literal(&format!("{{\"{}\"}}", value.replace('\\', "\\\\").replace('"', "\\\"")))
    } else if list && column.labels.is_empty() {
        dialect.literal(&format!("[{}]", serde_json::Value::String(value.to_string())))
    } else {
        dialect.literal(value)
    };
    match &column.cast {
        Some(cast) => format!("CAST({literal} AS {cast})"),
        None => literal,
    }
}

/// What an administrator's flag is set to, when the column is one the dialect can set.
fn flag(column: &Column, dialect: Dialect) -> Option<&'static str> {
    match dialect {
        Dialect::Sqlite => Some("1"),
        Dialect::Postgres if column.ty.contains("BOOL") => Some("TRUE"),
        _ if integer(column) || column.ty == "BIT" => Some("1"),
        _ => None,
    }
}

/// A value for a column a granted row must fill that the grant itself does not name: a time,
/// a generated identifier. `None` when there is none to give, and the table is left alone.
fn filler(column: &Column, dialect: Dialect) -> Option<String> {
    let lower = column.name.to_ascii_lowercase();
    // SQLite gives an integer primary key a row's own number.
    let numbered = dialect == Dialect::Sqlite && column.primary && integer(column);
    if column.primary && !integer(column) && !column.default {
        return Some(dialect.random(column));
    }
    if !column.not_null || column.default || numbered {
        return Some(String::new());
    }
    if lower.ends_with("_at") || lower.ends_with("_on") || lower.contains("time") || lower.contains("date") {
        return Some(dialect.now(column));
    }
    // SQLite keeps any value in any column; the others an identifier of their type only.
    if (lower == "id" || lower == "uuid") && (dialect == Dialect::Sqlite || !integer(column)) {
        return Some(dialect.random(column));
    }
    None
}

/// The table of the program's accounts: the first of `USER_TABLES` the schema has.
fn accounts(tables: &[Table]) -> Option<usize> {
    USER_TABLES.iter().find_map(|wanted| tables.iter().position(|table| table.name.to_ascii_lowercase().trim_start_matches('_') == *wanted))
}

/// One promotion as statements, with what each does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Planned {
    /// The role it gives (`Chef`, `admin`), when a column or a grant names one.
    pub role: Option<String>,
    pub statements: Vec<(String, String)>,
}

/// The `choice`th value of a role column (its last for a later choice), counting how many it has.
fn pick(column: &Column, choice: usize, choices: &mut usize, role: &mut Option<String>) -> Option<String> {
    let values = role_values(column);
    let value = values.get(choice).or(values.last())?.clone();
    *choices = (*choices).max(values.len());
    role.get_or_insert_with(|| value.clone());
    Some(value)
}

/// The `choice`th promotion of the schema's accounts, and how many it has: every role column
/// takes its `choice`th value.
fn planned(tables: &[Table], dialect: Dialect, choice: usize) -> (Planned, usize) {
    let mut planned = Planned::default();
    let mut choices = 1;
    let named = |table: &Table, names: &[&str]| -> Option<Column> {
        table.columns.iter().find(|column| names.contains(&column.name.to_ascii_lowercase().as_str())).cloned()
    };
    let Some(users) = accounts(tables).map(|index| &tables[index]) else {
        return (planned, 0);
    };
    let user_key = users
        .columns
        .iter()
        .find(|column| column.primary)
        .map(|column| column.name.clone())
        .or_else(|| named(users, &["id", "user_id", "uuid"]).map(|column| column.name))
        .or_else(|| (dialect == Dialect::Sqlite).then(|| "rowid".to_string()));
    // A column of the users.
    let mut sets = Vec::new();
    for column in &users.columns {
        let lower = column.name.to_ascii_lowercase();
        let list = ROLE_LISTS.contains(&lower.as_str());
        if ROLE_FLAGS.contains(&lower.as_str()) {
            if let Some(value) = flag(column, dialect) {
                sets.push(format!("{} = {value}", dialect.ident(&column.name)));
            }
        } else if (ROLE_TEXT.contains(&lower.as_str()) || list) && !integer(column) {
            if let Some(value) = pick(column, choice, &mut choices, &mut planned.role) {
                sets.push(format!("{} = {}", dialect.ident(&column.name), role_literal(column, &value, dialect, list)));
            }
        }
    }
    if !sets.is_empty() {
        let given = match &planned.role {
            Some(role) => format!("the role `{role}`"),
            None => "an administrator's role".to_string(),
        };
        planned.statements.push((
            format!("UPDATE {} SET {};", dialect.table(users), sets.join(", ")),
            format!("the accounts of `{}` were given {given} ({})", users.name, sets.join(", ")),
        ));
    }
    let roles_table = tables.iter().find(|table| ["roles", "role"].contains(&table.name.to_ascii_lowercase().trim_start_matches('_')));
    for table in tables.iter().filter(|table| !(table.name == users.name && table.schema == users.schema)) {
        let Some(user_key) = &user_key else { break };
        let Some(reference) = named(table, USER_REFERENCES) else { continue };
        let role_text = named(table, ROLE_TEXT).filter(|column| !integer(column));
        let role_id = named(table, &["role_id"]);
        let mut columns = vec![dialect.ident(&reference.name)];
        let mut values = vec![format!("u.{}", dialect.ident(user_key))];
        let mut from = format!("{} u", dialect.table(users));
        let what;
        match (&role_text, &role_id, roles_table) {
            (Some(role), _, _) => {
                let Some(value) = pick(role, choice, &mut choices, &mut planned.role) else { continue };
                columns.push(dialect.ident(&role.name));
                values.push(role_literal(role, &value, dialect, false));
                what = format!("a grant of the role `{value}` in `{}`", table.name);
            }
            (None, Some(role), Some(roles)) => {
                let Some(name) = named(roles, &["name", "role", "slug", "title"]) else { continue };
                let key = roles.columns.iter().find(|column| column.primary).map(|column| column.name.clone()).unwrap_or_else(|| "id".to_string());
                let text = match dialect {
                    Dialect::Postgres => format!("r.{}::text", dialect.ident(&name.name)),
                    _ => format!("r.{}", dialect.ident(&name.name)),
                };
                columns.push(dialect.ident(&role.name));
                values.push(format!("r.{}", dialect.ident(&key)));
                from = format!("{from}, {} r WHERE lower({text}) IN ({ADMIN_NAMES})", dialect.table(roles));
                what = format!("a link to the administrator's role of `{}` in `{}`", roles.name, table.name);
            }
            _ => continue,
        }
        // The other columns: a wildcard for a scope, a filler for what the row needs.
        let mut fillable = true;
        for column in &table.columns {
            if columns.contains(&dialect.ident(&column.name)) {
                continue;
            }
            let lower = column.name.to_ascii_lowercase();
            if SCOPES.contains(&lower.as_str()) && !integer(column) {
                columns.push(dialect.ident(&column.name));
                values.push("'*'".to_string());
                continue;
            }
            match filler(column, dialect) {
                Some(value) if value.is_empty() => {}
                Some(value) => {
                    columns.push(dialect.ident(&column.name));
                    values.push(value);
                }
                None => {
                    fillable = false;
                    break;
                }
            }
        }
        if fillable {
            let (columns, values, target) = (columns.join(", "), values.join(", "), dialect.table(table));
            let statement = match dialect {
                Dialect::Sqlite => format!("INSERT OR IGNORE INTO {target} ({columns}) SELECT {values} FROM {from};"),
                Dialect::Postgres => format!("INSERT INTO {target} ({columns}) SELECT {values} FROM {from} ON CONFLICT DO NOTHING;"),
                Dialect::Mysql => format!("INSERT IGNORE INTO {target} ({columns}) SELECT {values} FROM {from};"),
            };
            planned.statements.push((statement, format!("every account was given {what}")));
        }
    }
    (planned, choices)
}

/// The promotions of every account of a schema's users table, one per value of its roles, the
/// likeliest first, for the three ways programs keep roles: a column of the users (`role`,
/// `is_admin`), a table of grants (`user_id`, `role`[, `collection`]), and a table linking users
/// to a table of named roles (`user_id`, `role_id` → `roles.name`). Administrators' flags are
/// set in every one.
pub fn attempts(tables: &[Table], dialect: Dialect) -> Vec<Planned> {
    let (first, choices) = planned(tables, dialect, 0);
    if first.statements.is_empty() {
        return Vec::new();
    }
    let mut found = vec![first];
    for choice in 1..choices.min(MAX_VALUES) {
        let (next, _) = planned(tables, dialect, choice);
        if !found.contains(&next) {
            found.push(next);
        }
    }
    found
}

/// A database of the program's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Database {
    /// A SQLite file in the application's container.
    Sqlite(String),
    /// A database of a service the sandbox runs beside the program, by its name in the service.
    Service(Service, String),
}

impl Database {
    pub fn dialect(&self) -> Dialect {
        match self {
            Database::Service(Service::Mysql, _) => Dialect::Mysql,
            Database::Service(..) => Dialect::Postgres,
            Database::Sqlite(_) => Dialect::Sqlite,
        }
    }

    fn describe(&self) -> String {
        match self {
            Database::Sqlite(path) => format!("`{path}`"),
            Database::Service(service, name) => format!("the {} service's database `{name}`", service.name()),
        }
    }

    /// Runs `sql` in the database: what it printed, or why it failed.
    fn run(&self, sandbox: &mut dyn Sandbox, sql: &str, write: bool) -> Result<String, String> {
        match self {
            Database::Sqlite(path) => {
                let mode = if write { "" } else { " -readonly" };
                sandbox.run_in_app(&format!("sqlite3{mode} {}", crate::util::shell_quote(path)), Some(&format!(".timeout 5000\n{sql}\n")))
            }
            Database::Service(service, name) => {
                let client = service.client_for(name).ok_or_else(|| format!("the {} service is not a SQL database", service.name()))?;
                let command: Vec<&str> = client.iter().map(String::as_str).collect();
                sandbox.run_in_service(*service, &command, Some(sql))
            }
        }
    }
}

/// A statement of a promotion, in the database it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub database: Database,
    pub statement: String,
    pub what: String,
}

/// One promotion of the program's accounts, in every database of theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promotion {
    /// The role it gives, when a column or a grant names one.
    pub role: Option<String>,
    pub steps: Vec<Step>,
}

impl Promotion {
    /// Whether it changed a service's database, which outlives the program's restarts (a SQLite
    /// file is the program's own, fresh at each start).
    pub fn in_service(&self) -> bool {
        self.steps.iter().any(|step| matches!(step.database, Database::Service(..)))
    }

    /// What it made of the account, for a finding's `how`: "promoted in the program's
    /// PostgreSQL database to role `Chef`".
    pub fn describe(&self) -> String {
        let mut kinds: Vec<&str> = Vec::new();
        for step in &self.steps {
            let kind = step.database.dialect().name();
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        let database = format!("the program's {} database", kinds.join(" and "));
        match &self.role {
            Some(role) => format!("promoted in {database} to role `{role}`"),
            None => format!("given an administrator's role in {database}"),
        }
    }
}

/// The most databases of one service a promotion inspects.
const MAX_SERVICE_DATABASES: usize = 4;

/// The SQLite databases the program keeps in the sandbox.
fn sqlite_files(sandbox: &mut dyn Sandbox) -> Result<Vec<String>, String> {
    let found = sandbox.run_in_app(
        "for f in $(find /app /data /tmp -maxdepth 4 -type f \\( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \\) -size +0 2>/dev/null | head -8); do [ \"$(head -c 15 \"$f\")\" = 'SQLite format 3' ] && echo \"$f\"; done",
        None,
    )?;
    Ok(found.lines().map(str::trim).filter(|line| line.starts_with('/')).map(str::to_string).collect())
}

/// The tables of a database, with the roles its accounts hold now read into their columns.
fn read_tables(sandbox: &mut dyn Sandbox, database: &Database) -> Result<Vec<Table>, String> {
    let dialect = database.dialect();
    let mut tables = match database {
        Database::Sqlite(path) => tables(&sandbox.run_in_app(&format!("sqlite3 -readonly {} .schema", crate::util::shell_quote(path)), None)?),
        Database::Service(..) => {
            let mut output = database.run(sandbox, schema_query(dialect), false)?;
            if dialect == Dialect::Mysql {
                output.push_str(&database.run(sandbox, CHECK_QUERY, false).unwrap_or_default());
            }
            service_tables(&output, dialect)
        }
    };
    // The role the account holds was refused: the column's other labels are tried.
    if let Some(index) = accounts(&tables) {
        let target = dialect.table(&tables[index]);
        // The role of the account the verifier just registered, the newest by its key (seeded
        // accounts may hold every role: Damn-Vulnerable-RESTaurant seeds a Chef, an Employee and a
        // Customer), else the roles every account holds.
        let newest = tables[index].columns.iter().find(|key| key.primary && integer(key)).map(|key| dialect.ident(&key.name));
        for column in tables[index].columns.iter_mut() {
            let lower = column.name.to_ascii_lowercase();
            if column.labels.is_empty() || column.ty == "ARRAY" || !ROLE_TEXT.contains(&lower.as_str()) {
                continue;
            }
            let value = match dialect {
                Dialect::Postgres => format!("{}::text", dialect.ident(&column.name)),
                _ => dialect.ident(&column.name),
            };
            let query = match &newest {
                Some(key) => format!("SELECT {value} FROM {target} ORDER BY {key} DESC LIMIT 1;"),
                None => format!("SELECT DISTINCT {value} FROM {target} LIMIT 20;"),
            };
            let Ok(held) = database.run(sandbox, &query, false) else { continue };
            let held: Vec<String> = rows(&held, dialect).into_iter().filter_map(|row| row.into_iter().next()).filter(|label| column.labels.contains(label)).collect();
            if !held.is_empty() {
                column.held = held;
            }
        }
    }
    Ok(tables)
}

/// The promotions of the program's accounts in each database of theirs in the sandbox (its
/// SQLite files, the PostgreSQL or MySQL service beside it), one per value of their roles,
/// the likeliest first and at most `MAX_VALUES`; why there is none.
pub fn plan(sandbox: &mut dyn Sandbox) -> Result<Vec<Promotion>, String> {
    let mut databases: Vec<Database> = Vec::new();
    let mut reasons = Vec::new();
    match sqlite_files(sandbox) {
        Ok(files) => databases.extend(files.into_iter().map(Database::Sqlite)),
        Err(reason) => reasons.push(reason),
    }
    // Each database of a service: the sandbox's own and any the program created under a name of
    // its configuration's (`POSTGRES_DB` in its committed `.env`).
    for service in sandbox.services().into_iter().filter(|service| matches!(service, Service::Postgres | Service::Mysql)) {
        let mut names: Vec<String> = service
            .databases_query()
            .and_then(|query| Database::Service(service, crate::sandbox::services::DATABASE.to_string()).run(sandbox, query, false).ok())
            .map(|listed| listed.lines().map(str::trim).filter(|name| !name.is_empty()).take(MAX_SERVICE_DATABASES).map(str::to_string).collect())
            .unwrap_or_default();
        if names.is_empty() {
            names.push(crate::sandbox::services::DATABASE.to_string());
        }
        databases.extend(names.into_iter().map(|name| Database::Service(service, name)));
    }
    if databases.is_empty() {
        return Err("the program keeps no SQLite database in the sandbox, and no PostgreSQL or MySQL service runs beside it".to_string());
    }
    let mut planned: Vec<(Database, Vec<Planned>)> = Vec::new();
    for database in databases {
        match read_tables(sandbox, &database) {
            Ok(tables) => {
                let found = attempts(&tables, database.dialect());
                if found.is_empty() {
                    // What was read, for the reason: the tables, and the accounts table's columns.
                    let names: Vec<String> = tables.iter().take(12).map(|table| table.name.clone()).collect();
                    let account = accounts(&tables).map(|index| {
                        let columns: Vec<String> = tables[index]
                            .columns
                            .iter()
                            .take(16)
                            .map(|column| if column.labels.is_empty() { format!("{}:{}", column.name, column.ty) } else { format!("{}:{}[{}]", column.name, column.ty, column.labels.join("|")) })
                            .collect();
                        format!("; accounts table `{}`: {}", tables[index].name, columns.join(", "))
                    });
                    reasons.push(format!("{} holds {} table(s) ({}){}", database.describe(), tables.len(), names.join(", "), account.unwrap_or_default()));
                } else {
                    planned.push((database, found));
                }
            }
            Err(reason) => reasons.push(format!("the schema of {} could not be read: {}", database.describe(), crate::util::clip(&reason, 160))),
        }
    }
    let count = planned.iter().map(|(_, found)| found.len()).max().unwrap_or(0).min(MAX_VALUES);
    if count == 0 {
        reasons.insert(0, "no table of the program's databases holds an account's role".to_string());
        return Err(reasons.join("; "));
    }
    Ok((0..count)
        .map(|choice| {
            let mut promotion = Promotion { role: None, steps: Vec::new() };
            for (database, found) in &planned {
                let Some(attempt) = found.get(choice).or(found.last()) else { continue };
                if promotion.role.is_none() {
                    promotion.role = attempt.role.clone();
                }
                for (statement, what) in &attempt.statements {
                    promotion.steps.push(Step { database: database.clone(), statement: statement.clone(), what: what.clone() });
                }
            }
            promotion
        })
        .collect())
}

/// Applies a promotion: what was changed (and what could not be), or why nothing was.
pub fn apply(sandbox: &mut dyn Sandbox, promotion: &Promotion) -> Result<Vec<String>, String> {
    let (mut done, mut failed) = (Vec::new(), Vec::new());
    for step in &promotion.steps {
        match step.database.run(sandbox, &step.statement, true) {
            Ok(_) => done.push(format!("{} ({})", step.what, step.database.describe())),
            Err(error) => failed.push(format!("could not apply `{}`: {}", step.statement, crate::util::clip(&error, 160))),
        }
    }
    if done.is_empty() {
        return Err(failed.join("; "));
    }
    done.extend(failed);
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_every_account_holds_leave_every_label_to_try() {
        let mut role = Column { name: "role".into(), ty: "ENUM".into(), not_null: false, default: false, primary: false, labels: vec!["CHEF".into(), "EMPLOYEE".into(), "CUSTOMER".into()], cast: None, held: Vec::new() };
        role.held = vec!["CUSTOMER".into()];
        assert_eq!(role_values(&role), vec!["CHEF", "EMPLOYEE"]);
        role.held = vec!["CHEF".into(), "EMPLOYEE".into(), "CUSTOMER".into()];
        assert_eq!(role_values(&role).len(), 3, "seeded accounts of every role: none is known to be the verifier's");
    }

    #[test]
    fn a_promotion_in_a_service_outlives_the_program() {
        let step = |database: Database| Step { database, statement: String::new(), what: String::new() };
        let file = Promotion { role: None, steps: vec![step(Database::Sqlite("/app/db.sqlite3".into()))] };
        assert!(!file.in_service(), "a SQLite file is fresh at each start");
        let service = Promotion { role: Some("Chef".into()), steps: vec![step(Database::Service(crate::sandbox::services::Service::Postgres, "spector".into()))] };
        assert!(service.in_service());
    }

    fn statements(tables: &[Table]) -> Vec<(String, String)> {
        attempts(tables, Dialect::Sqlite).into_iter().next().map(|planned| planned.statements).unwrap_or_default()
    }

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
        // A free-text role is given `admin`, then `ADMIN`, then `administrator`.
        let all = attempts(&found, Dialect::Sqlite);
        let roles: Vec<Option<&str>> = all.iter().map(|planned| planned.role.as_deref()).collect();
        assert_eq!(roles, [Some("admin"), Some("ADMIN"), Some("administrator")]);
        assert!(all[2].statements[0].0.contains("SELECT u.\"id\", 'administrator', "), "{:?}", all[2]);
    }

    #[test]
    fn a_role_column_and_a_linked_roles_table_are_promoted_too() {
        let schema = "CREATE TABLE IF NOT EXISTS \"users\" (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, role TEXT NOT NULL DEFAULT 'user', is_admin BOOLEAN NOT NULL DEFAULT 0);\nCREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL);\nCREATE TABLE user_roles (user_id INTEGER NOT NULL, role_id INTEGER NOT NULL, PRIMARY KEY (user_id, role_id));";
        let planned = statements(&tables(schema));
        assert_eq!(planned[0].0, "UPDATE \"users\" SET \"role\" = 'admin', \"is_admin\" = 1;");
        assert!(planned[1].0.contains("INSERT OR IGNORE INTO \"user_roles\" (\"user_id\", \"role_id\") SELECT u.\"id\", r.\"id\" FROM \"users\" u, \"roles\" r WHERE lower(r.\"name\") IN ("), "{}", planned[1].0);
        assert!(statements(&tables("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")).is_empty());
    }

    #[test]
    fn a_sqlite_check_spells_out_the_roles() {
        let schema = "CREATE TABLE accounts (id INTEGER PRIMARY KEY, kind TEXT);\nCREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('user', 'moderator', 'superadmin')), level TEXT, CHECK (level IN ('low','high')));";
        let found = tables(schema);
        assert_eq!(found[1].columns[1].labels, ["user", "moderator", "superadmin"]);
        assert_eq!(found[1].columns[2].labels, ["low", "high"], "a table's CHECK limits its column");
        // `users` is the accounts' table before `accounts`; the administrator's label first.
        let roles: Vec<Option<String>> = attempts(&found, Dialect::Sqlite).into_iter().map(|planned| planned.role).collect();
        assert_eq!(roles, [Some("superadmin".to_string()), Some("moderator".to_string()), Some("user".to_string())]);
    }

    #[test]
    fn an_enums_labels_are_tried_administrators_first_then_from_both_ends() {
        let column = |labels: &[&str], held: &[&str]| Column {
            name: "role".into(),
            ty: "ENUM".into(),
            labels: labels.iter().map(|label| label.to_string()).collect(),
            held: held.iter().map(|label| label.to_string()).collect(),
            ..Column::default()
        };
        // RESTaurant: the account is a `Customer`, declared last: the other end first.
        assert_eq!(role_values(&column(&["Chef", "Employee", "Customer"], &["Customer"])), ["Chef", "Employee"]);
        // The held role declared first: the last first.
        assert_eq!(role_values(&column(&["guest", "member", "editor", "publisher"], &["guest"])), ["publisher", "member", "editor"]);
        // Unknown: the last, the first, then the rest from the end.
        assert_eq!(role_values(&column(&["a", "b", "c", "d", "e"], &[])), ["e", "a", "d", "c"]);
        // Administrators' labels first, in their rank, at most four values.
        assert_eq!(
            role_values(&column(&["USER", "STAFF", "ROLE_ADMIN", "OWNER", "AUDITOR", "GUEST"], &["USER"])),
            ["ROLE_ADMIN", "OWNER", "STAFF", "GUEST"]
        );
        assert_eq!(role_values(&column(&["user"], &["user"])), Vec::<String>::new(), "nothing but the refused role");
        assert_eq!(role_values(&Column { name: "role".into(), ty: "TEXT".into(), ..Column::default() }), ["admin", "ADMIN", "administrator"]);
    }

    /// RESTaurant's schema as `schema_query` prints it from PostgreSQL: `users.role` is the enum
    /// `userrole`, a grant table keeps free-text roles, and the accounts have flags.
    const POSTGRES: &str = "C\tpublic\torders\tid\tINTEGER\tint4\tNO\t1\tnextval('orders_id_seq'::regclass)\t1\n\
        C\tpublic\torders\tuser_id\tINTEGER\tint4\tYES\t0\t\t0\n\
        C\tpublic\tusers\tid\tINTEGER\tint4\tNO\t1\tnextval('users_id_seq'::regclass)\t1\n\
        C\tpublic\tusers\tusername\tCHARACTER VARYING\tvarchar\tNO\t0\t\t0\n\
        C\tpublic\tusers\trole\tUSER-DEFINED\tuserrole\tNO\t0\t\t0\n\
        C\tpublic\tusers\tis_staff\tBOOLEAN\tbool\tNO\t1\tfalse\t0\n\
        C\tpublic\tusers\tlevel\tINTEGER\tint4\tYES\t0\t\t0\n\
        C\tpublic\tuser_grants\tid\tUUID\tuuid\tNO\t0\t\t1\n\
        C\tpublic\tuser_grants\tuser_id\tINTEGER\tint4\tNO\t0\t\t0\n\
        C\tpublic\tuser_grants\trole\tTEXT\ttext\tNO\t0\t\t0\n\
        C\tpublic\tuser_grants\tgranted_at\tTIMESTAMP WITH TIME ZONE\ttimestamptz\tNO\t0\t\t0\n\
        E\tpublic\torderstatus\tPending\n\
        E\tpublic\tuserrole\tChef\n\
        E\tpublic\tuserrole\tEmployee\n\
        E\tpublic\tuserrole\tCustomer\n\
        E\tpublic\torderstatus\tDelivered\n\
        K\tpublic\tusers\tCHECK ((level > 0))\n";

    #[test]
    fn a_postgres_schema_is_read_with_its_enums_labels_in_their_order() {
        let found = service_tables(POSTGRES, Dialect::Postgres);
        assert_eq!(found.iter().map(|table| table.name.as_str()).collect::<Vec<_>>(), ["orders", "users", "user_grants"]);
        let users = &found[1];
        assert_eq!(users.schema.as_deref(), Some("public"));
        let role = &users.columns[2];
        assert_eq!((role.ty.as_str(), role.labels.as_slice(), role.cast.as_deref()), ("ENUM", ["Chef", "Employee", "Customer"].map(String::from).as_slice(), Some("\"public\".\"userrole\"")));
        assert!(users.columns[0].primary && users.columns[0].default && users.columns[0].not_null);
        assert!(users.columns[4].labels.is_empty(), "a CHECK that lists nothing");
        let mut found = found;
        found[1].columns[2].held = vec!["Customer".into()];
        let all = attempts(&found, Dialect::Postgres);
        assert_eq!(all.len(), 3, "{all:#?}");
        assert_eq!(all[0].role.as_deref(), Some("Chef"));
        assert_eq!(all[0].statements[0].0, "UPDATE \"public\".\"users\" SET \"role\" = CAST('Chef' AS \"public\".\"userrole\"), \"is_staff\" = TRUE;");
        assert_eq!(
            all[0].statements[1].0,
            "INSERT INTO \"public\".\"user_grants\" (\"user_id\", \"role\", \"id\", \"granted_at\") SELECT u.\"id\", 'admin', gen_random_uuid(), CURRENT_TIMESTAMP FROM \"public\".\"users\" u ON CONFLICT DO NOTHING;"
        );
        // The enum's next label; the grant's next value; the enum, out of labels, keeps its last.
        assert!(all[1].statements[0].0.contains("CAST('Employee' AS"), "{:?}", all[1]);
        assert!(all[1].statements[1].0.contains("'ADMIN'"));
        assert!(all[2].statements[0].0.contains("CAST('Employee' AS") && all[2].statements[1].0.contains("'administrator'"));
        assert_eq!(all[1].statements[1].1, "every account was given a grant of the role `ADMIN` in `user_grants`");
    }

    #[test]
    fn a_postgres_check_and_an_enum_array_spell_out_roles_too() {
        let output = "C\tapp\tmembers\tid\tUUID\tuuid\tNO\t1\tgen_random_uuid()\t1\n\
            C\tapp\tmembers\taccess_level\tCHARACTER VARYING\tvarchar\tNO\t1\t'reader'::character varying\t0\n\
            C\tapp\tmembers\troles\tARRAY\t_grade\tYES\t0\t\t0\n\
            E\tapp\tgrade\tjunior\n\
            E\tapp\tgrade\tsenior\n\
            K\tapp\tmembers\tCHECK (((access_level)::text = ANY ((ARRAY['reader'::character varying, 'writer'::character varying, 'owner'::character varying])::text[])))\n";
        let found = service_tables(output, Dialect::Postgres);
        let access = &found[0].columns[1];
        assert_eq!(access.labels, ["reader", "writer", "owner"]);
        assert_eq!(access.held, ["reader"], "its default is the role held until one is read");
        assert_eq!(found[0].columns[2].cast.as_deref(), Some("\"app\".\"grade\"[]"));
        let all = attempts(&found, Dialect::Postgres);
        assert_eq!(all[0].statements[0].0, "UPDATE \"app\".\"members\" SET \"access_level\" = 'owner', \"roles\" = CAST('{\"senior\"}' AS \"app\".\"grade\"[]);");
        assert_eq!(all.len(), 2);
        assert!(all[1].statements[0].0.contains("'writer'") && all[1].statements[0].0.contains("'{\"junior\"}'"));
    }

    #[test]
    fn a_mysql_schema_is_read_with_its_enums_and_checks() {
        // `mysql -NB` escapes a backslash; MySQL writes a CHECK's quotes escaped.
        let columns = "C\tspector\tusers\tid\tINT\tint\tNO\t1\t\t1\n\
            C\tspector\tusers\trole\tENUM\tenum('Customer','Employee','Chef')\tNO\t1\tCustomer\t0\n\
            C\tspector\tusers\tis_admin\tTINYINT\ttinyint(1)\tNO\t1\t0\t0\n\
            C\tspector\tusers\tadmin\tVARCHAR\tvarchar(10)\tYES\t0\t\t0\n\
            C\tspector\tgrants\tid\tINT\tint\tNO\t1\t\t1\n\
            C\tspector\tgrants\tuser_id\tINT\tint\tNO\t0\t\t0\n\
            C\tspector\tgrants\tpermission\tVARCHAR\tvarchar(20)\tNO\t0\t\t0\n\
            C\tspector\tgrants\tresource\tVARCHAR\tvarchar(50)\tNO\t0\t\t0\n";
        let checks = "K\tspector\tgrants\t(`permission` in (_utf8mb4\\\\'read\\\\',_utf8mb4\\\\'write\\\\',_utf8mb4\\\\'manage\\\\'))\n";
        let found = service_tables(&format!("{columns}{checks}"), Dialect::Mysql);
        let users = &found[0];
        assert_eq!(users.columns[1].labels, ["Customer", "Employee", "Chef"]);
        assert_eq!(users.columns[1].held, ["Customer"]);
        assert_eq!(users.columns[2].ty, "BOOLEAN");
        assert_eq!(found[1].columns[2].labels, ["read", "write", "manage"]);
        let all = attempts(&found, Dialect::Mysql);
        // The account holds `Customer`, declared first: from the other end.
        assert_eq!(all[0].statements[0].0, "UPDATE `spector`.`users` SET `role` = 'Chef', `is_admin` = 1;", "a text flag is left alone");
        assert_eq!(all[0].statements[1].0, "INSERT IGNORE INTO `spector`.`grants` (`user_id`, `permission`, `resource`) SELECT u.`id`, 'manage', '*' FROM `spector`.`users` u;");
        assert_eq!(all.len(), 3);
        // The CHECK's list from both ends: `manage`, `read`, `write`; the enum keeps its last.
        assert!(all[1].statements[0].0.contains("'Employee'") && all[1].statements[1].0.contains("'read'"), "{:?}", all[1]);
        assert!(all[2].statements[0].0.contains("'Employee'") && all[2].statements[1].0.contains("'write'"), "{:?}", all[2]);
    }

    #[test]
    fn a_promotion_says_where_and_to_what() {
        let step = |database: Database| Step { database, statement: String::new(), what: String::new() };
        let promotion = Promotion { role: Some("Chef".into()), steps: vec![step(Database::Service(Service::Postgres, "spector".into()))] };
        assert_eq!(promotion.describe(), "promoted in the program's PostgreSQL database to role `Chef`");
        let flags = Promotion { role: None, steps: vec![step(Database::Sqlite("/app/app.db".into())), step(Database::Service(Service::Mysql, "spector".into()))] };
        assert_eq!(flags.describe(), "given an administrator's role in the program's SQLite and MySQL database");
    }
}
