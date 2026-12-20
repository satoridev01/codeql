//! The services a program needs beside it to start: a database or a cache.
//!
//! A server that opens a connection pool before it listens exits when nothing answers, and
//! then nothing in it can be proven. The Docker runtime therefore starts the service the
//! project declares (from its dependencies and from the URLs of its example environment) on
//! the sandbox's internal network, and points the program at it. The service is empty: a
//! program that creates its schema at startup works, one that expects an existing one does
//! not, and says so in its output.

use std::path::Path;

/// A service the sandbox can provide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Postgres,
    Mysql,
    Redis,
    Mongo,
}

pub const USER: &str = "spector";
pub const PASSWORD: &str = "spector-sandbox";
pub const DATABASE: &str = "spector";

impl Service {
    pub const ALL: [Service; 4] = [Service::Postgres, Service::Mysql, Service::Redis, Service::Mongo];

    pub fn name(self) -> &'static str {
        match self {
            Service::Postgres => "postgres",
            Service::Mysql => "mysql",
            Service::Redis => "redis",
            Service::Mongo => "mongo",
        }
    }

    /// The host name the program reaches it by.
    pub fn alias(self) -> &'static str {
        match self {
            Service::Postgres => "spector-postgres",
            Service::Mysql => "spector-mysql",
            Service::Redis => "spector-redis",
            Service::Mongo => "spector-mongo",
        }
    }

    /// The repository of its image, and the tags tried first. An image already on the host
    /// is preferred over a download.
    pub fn images(self) -> (&'static str, &'static [&'static str]) {
        match self {
            // The official image with the `vector` extension: a program that creates it at
            // startup (embeddings, semantic search) starts; the others do not notice.
            Service::Postgres => ("pgvector/pgvector", &["pg16", "pg17", "pg18", "pg15"]),
            Service::Mysql => ("mysql", &["8.4", "8.0", "8", "lts", "latest"]),
            Service::Redis => ("redis", &["7-alpine", "7", "alpine", "8-alpine", "8", "latest"]),
            Service::Mongo => ("mongo", &["7", "7.0", "8", "8.0", "6", "latest"]),
        }
    }

    /// Environment of the service's own container.
    pub fn container_env(self) -> Vec<(&'static str, &'static str)> {
        match self {
            Service::Postgres => vec![("POSTGRES_USER", USER), ("POSTGRES_PASSWORD", PASSWORD), ("POSTGRES_DB", DATABASE)],
            Service::Mysql => vec![
                ("MYSQL_USER", USER),
                ("MYSQL_PASSWORD", PASSWORD),
                ("MYSQL_DATABASE", DATABASE),
                ("MYSQL_ROOT_PASSWORD", PASSWORD),
            ],
            Service::Redis | Service::Mongo => Vec::new(),
        }
    }

    /// The container's memory, its data directory's tmpfs included.
    pub fn memory(self) -> &'static str {
        match self {
            Service::Postgres => "1536m",
            Service::Mysql => "2560m",
            Service::Redis => "512m",
            Service::Mongo => "2560m",
        }
    }

    /// Where the service keeps its data. It is a tmpfs: the sandbox's databases are empty and
    /// thrown away, and a busy disk made a database's initialization outlast its readiness wait.
    pub fn data_dir(self) -> &'static str {
        match self {
            Service::Postgres => "/var/lib/postgresql/data",
            Service::Mysql => "/var/lib/mysql",
            Service::Redis => "/data",
            Service::Mongo => "/data/db",
        }
    }

    /// A command that succeeds inside the container once the service accepts connections.
    pub fn ready(self) -> Vec<String> {
        let command: &[&str] = match self {
            Service::Postgres => &["pg_isready", "-q", "-h", "127.0.0.1", "-U", USER, "-d", DATABASE],
            Service::Mysql => &["sh", "-c", "mysqladmin ping -h 127.0.0.1 -uroot -p\"$MYSQL_ROOT_PASSWORD\" --silent"],
            Service::Redis => &["redis-cli", "ping"],
            Service::Mongo => &["sh", "-c", "mongosh --quiet --eval 'db.runCommand({ping:1}).ok' || mongo --quiet --eval 'db.runCommand({ping:1}).ok'"],
        };
        command.iter().map(|part| (*part).to_string()).collect()
    }

    /// The command, run inside the service's own container, that runs the SQL on its standard
    /// input in the service's database `database` (the sandbox's own, or one a program created
    /// under a name of its configuration) and prints rows tab-separated, without headers,
    /// failing on the first error. `None` for a service that is not a SQL database.
    pub fn client_for(self, database: &str) -> Option<Vec<String>> {
        let (password, command): (&str, Vec<&str>) = match self {
            Service::Postgres => (
                "PGPASSWORD",
                vec!["psql", "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", USER, "-d", database],
            ),
            // Its root has every table of every database (`MYSQL_ROOT_PASSWORD`).
            Service::Mysql => ("MYSQL_PWD", vec!["mysql", "-h", "127.0.0.1", "-uroot", "-N", "-B", database]),
            Service::Redis | Service::Mongo => return None,
        };
        let mut client = vec!["env".to_string(), format!("{password}={PASSWORD}")];
        client.extend(command.iter().map(|part| (*part).to_string()));
        Some(client)
    }

    /// The query that lists a SQL service's databases besides its own administrative ones.
    pub fn databases_query(self) -> Option<&'static str> {
        match self {
            Service::Postgres => Some("SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY datname;"),
            Service::Mysql => Some("SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY schema_name;"),
            Service::Redis | Service::Mongo => None,
        }
    }

    pub fn port(self) -> u16 {
        match self {
            Service::Postgres => 5432,
            Service::Mysql => 3306,
            Service::Redis => 6379,
            Service::Mongo => 27017,
        }
    }

    /// The URL the program connects with.
    pub fn url(self) -> String {
        let (alias, port) = (self.alias(), self.port());
        match self {
            Service::Postgres => format!("postgres://{USER}:{PASSWORD}@{alias}:{port}/{DATABASE}"),
            Service::Mysql => format!("mysql://{USER}:{PASSWORD}@{alias}:{port}/{DATABASE}"),
            Service::Redis => format!("redis://{alias}:{port}/0"),
            Service::Mongo => format!("mongodb://{alias}:{port}/{DATABASE}"),
        }
    }

    /// The service a configuration value's URL names, and the scheme that reaches the sandbox's
    /// one: the value's own, driver included (`postgresql+asyncpg`, `mysql+pymysql`: the library
    /// that reads it picks its driver by it), except TLS (`rediss`) and DNS discovery
    /// (`mongodb+srv`), which the sandbox's services do not offer.
    fn of_url(value: &str) -> Option<(Service, String)> {
        let (scheme, _) = value.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+.-_".contains(c)) {
            return None;
        }
        let service = match scheme.split('+').next().unwrap_or_default() {
            "postgres" | "postgresql" => Service::Postgres,
            "mysql" | "mariadb" => Service::Mysql,
            "redis" | "rediss" => Service::Redis,
            "mongodb" => Service::Mongo,
            _ => return None,
        };
        let kept = match service {
            Service::Postgres | Service::Mysql => scheme,
            Service::Redis => "redis".to_string(),
            Service::Mongo => "mongodb".to_string(),
        };
        Some((service, kept))
    }

    /// The service's URL with `scheme`.
    pub fn url_as(self, scheme: &str) -> String {
        let url = self.url();
        match url.split_once("://") {
            Some((_, rest)) => format!("{scheme}://{rest}"),
            None => url,
        }
    }

    /// Variables programs commonly read it from, set when the project's own example
    /// environment does not name one.
    fn variables(self) -> Vec<(&'static str, String)> {
        let (alias, port) = (self.alias().to_string(), self.port().to_string());
        match self {
            Service::Postgres => vec![
                ("DATABASE_URL", self.url()),
                ("POSTGRES_URL", self.url()),
                ("PGHOST", alias.clone()),
                ("PGPORT", port.clone()),
                ("PGUSER", USER.to_string()),
                ("PGPASSWORD", PASSWORD.to_string()),
                ("PGDATABASE", DATABASE.to_string()),
                // The spellings programs build their own URL from.
                ("PG_HOST", alias.clone()),
                ("PG_PORT", port.clone()),
                ("PG_USER", USER.to_string()),
                ("PG_PASS", PASSWORD.to_string()),
                ("PG_PASSWORD", PASSWORD.to_string()),
                ("PG_DB", DATABASE.to_string()),
                ("PG_DATABASE", DATABASE.to_string()),
                ("POSTGRES_HOST", alias.clone()),
                // The FastAPI full-stack template's spelling (Damn-Vulnerable-RESTaurant's too).
                ("POSTGRES_SERVER", alias.clone()),
                ("POSTGRES_PORT", port.clone()),
                ("POSTGRES_USER", USER.to_string()),
                ("POSTGRES_PASSWORD", PASSWORD.to_string()),
                ("POSTGRES_DB", DATABASE.to_string()),
                // The generic spellings, for the first relational service.
                ("DB_HOST", alias),
                ("DB_PORT", port),
                ("DB_USER", USER.to_string()),
                ("DB_PASSWORD", PASSWORD.to_string()),
                ("DB_NAME", DATABASE.to_string()),
            ],
            Service::Mysql => vec![
                ("DATABASE_URL", self.url()),
                ("MYSQL_URL", self.url()),
                ("MYSQL_HOST", alias.clone()),
                ("MYSQL_PORT", port.clone()),
                ("MYSQL_USER", USER.to_string()),
                ("MYSQL_PASSWORD", PASSWORD.to_string()),
                ("MYSQL_DATABASE", DATABASE.to_string()),
                ("MYSQL_DB", DATABASE.to_string()),
                ("DB_HOST", alias),
                ("DB_PORT", port),
                ("DB_USER", USER.to_string()),
                ("DB_PASSWORD", PASSWORD.to_string()),
                ("DB_NAME", DATABASE.to_string()),
            ],
            Service::Redis => vec![("REDIS_URL", self.url()), ("REDIS_HOST", alias), ("REDIS_PORT", port)],
            Service::Mongo => vec![("MONGODB_URI", self.url()), ("MONGODB_URL", self.url()), ("MONGO_URI", self.url()), ("MONGO_URL", self.url())],
        }
    }
}

/// Dependencies that mean a service whatever their features.
const BY_CRATE: &[(&str, Service)] = &[
    ("tokio-postgres", Service::Postgres),
    ("postgres", Service::Postgres),
    ("deadpool-postgres", Service::Postgres),
    ("bb8-postgres", Service::Postgres),
    ("sqlx-postgres", Service::Postgres),
    ("pgvector", Service::Postgres),
    ("mysql", Service::Mysql),
    ("mysql_async", Service::Mysql),
    ("sqlx-mysql", Service::Mysql),
    ("redis", Service::Redis),
    ("deadpool-redis", Service::Redis),
    ("bb8-redis", Service::Redis),
    ("fred", Service::Redis),
    ("mongodb", Service::Mongo),
];

/// Dependencies whose features choose the database.
const BY_FEATURE: &[&str] = &["sqlx", "diesel", "diesel-async", "sea-orm", "sea-query", "sea-orm-migration", "refinery", "tiberius"];

fn of_feature(feature: &str) -> Option<Service> {
    let feature = feature.to_ascii_lowercase();
    if feature.contains("postgres") || feature == "pg" {
        Some(Service::Postgres)
    } else if feature.contains("mysql") || feature.contains("mariadb") {
        Some(Service::Mysql)
    } else {
        None
    }
}

fn dependency_tables(manifest: &toml::Value) -> Vec<&toml::value::Table> {
    let mut places: Vec<Option<&toml::Value>> = vec![
        manifest.get("dependencies"),
        manifest.get("workspace").and_then(|workspace| workspace.get("dependencies")),
    ];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        places.extend(targets.values().map(|target| target.get("dependencies")));
    }
    places.into_iter().flatten().filter_map(toml::Value::as_table).collect()
}

/// The services the manifests in `texts` declare (a package's and its workspace root's).
pub fn declared(texts: &[String]) -> Vec<Service> {
    let mut found: Vec<Service> = Vec::new();
    let mut add = |service: Service| {
        if !found.contains(&service) {
            found.push(service);
        }
    };
    for text in texts {
        let Ok(manifest) = text.parse::<toml::Value>() else { continue };
        for table in dependency_tables(&manifest) {
            for (declared_name, spec) in table {
                let name = spec.get("package").and_then(toml::Value::as_str).unwrap_or(declared_name).replace('_', "-");
                if let Some((_, service)) = BY_CRATE.iter().find(|(known, _)| known.replace('_', "-") == name) {
                    add(*service);
                }
                if BY_FEATURE.contains(&name.as_str()) {
                    let features = spec.get("features").and_then(toml::Value::as_array);
                    for feature in features.into_iter().flatten().filter_map(toml::Value::as_str) {
                        if let Some(service) = of_feature(feature) {
                            add(service);
                        }
                    }
                }
            }
        }
    }
    found.sort();
    found
}

/// The client libraries of other languages that mean a service, by name as their manifests
/// write it (npm, PyPI, RubyGems, Maven, NuGet), and the images a compose file names.
const BY_PACKAGE: &[(&str, Service)] = &[
    ("mongoose", Service::Mongo), ("mongodb", Service::Mongo), ("pymongo", Service::Mongo), ("motor", Service::Mongo),
    ("mongoengine", Service::Mongo), ("mongoid", Service::Mongo), ("spring-boot-starter-data-mongodb", Service::Mongo),
    ("mongodb.driver", Service::Mongo), ("image: mongo", Service::Mongo),
    ("pg", Service::Postgres), ("pg-promise", Service::Postgres), ("postgres", Service::Postgres), ("psycopg2", Service::Postgres),
    ("psycopg2-binary", Service::Postgres), ("psycopg", Service::Postgres), ("asyncpg", Service::Postgres), ("pg8000", Service::Postgres),
    ("org.postgresql", Service::Postgres), ("npgsql", Service::Postgres), ("image: postgres", Service::Postgres), ("image: pgvector", Service::Postgres),
    ("mysql", Service::Mysql), ("mysql2", Service::Mysql), ("pymysql", Service::Mysql), ("mysqlclient", Service::Mysql),
    ("mysql-connector-python", Service::Mysql), ("aiomysql", Service::Mysql), ("mysql-connector-j", Service::Mysql),
    ("mysql.data", Service::Mysql), ("pomelo.entityframeworkcore.mysql", Service::Mysql), ("image: mysql", Service::Mysql), ("image: mariadb", Service::Mysql),
    ("redis", Service::Redis), ("ioredis", Service::Redis), ("jedis", Service::Redis), ("lettuce-core", Service::Redis),
    ("spring-boot-starter-data-redis", Service::Redis), ("stackexchange.redis", Service::Redis), ("image: redis", Service::Redis),
];

/// The manifests of other languages a program's directory may hold.
const OTHER_MANIFESTS: &[&str] = &[
    "package.json", "requirements.txt", "requirements-prod.txt", "pyproject.toml", "Pipfile", "setup.py", "Gemfile", "pom.xml",
    "build.gradle", "build.gradle.kts", "docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml",
];

/// The services other languages' manifests in `texts` declare: a client library named as a
/// whole word (a quoted name, a requirement at the start of a line, an artifact id), or a
/// compose service's image.
pub fn declared_elsewhere(texts: &[String]) -> Vec<Service> {
    let mut found: Vec<Service> = Vec::new();
    for text in texts {
        let lower = text.to_ascii_lowercase();
        for (name, service) in BY_PACKAGE {
            let named = if name.starts_with("image: ") {
                lower.contains(name)
            } else {
                [format!("\"{name}\""), format!("'{name}'"), format!("<artifactid>{name}</artifactid>"), format!("<groupid>{name}</groupid>"), format!("include=\"{name}\"")]
                    .iter()
                    .any(|quoted| lower.contains(quoted))
                    // A Gradle coordinate: `group:artifact:version`.
                    || (name.contains('.') && lower.contains(&format!("{name}:")))
                    || lower.lines().any(|line| {
                        let line = line.trim();
                        line.starts_with(name) && line[name.len()..].chars().next().is_none_or(|next| matches!(next, '=' | '>' | '<' | '~' | '!' | '[' | ' ' | ';'))
                    })
            };
            if named && !found.contains(service) {
                found.push(*service);
            }
        }
    }
    found
}

/// The services a build plan points its program at: a setting whose value is a service's URL or
/// names the sandbox's host for it (`REDIS_HOST=spector-redis`), or a command that names that
/// host. A monorepo declares its stores in a package the manifests read do not reach (Medplum's
/// Redis is its server package's).
pub fn named_by_plan(plan: &crate::build_agent::BuildPlan) -> Vec<Service> {
    let mut found = Vec::new();
    let texts: Vec<&str> = plan.env.values().map(String::as_str).chain(plan.fetch.iter().chain(&plan.build).map(String::as_str)).chain(std::iter::once(plan.start.as_str())).collect();
    for service in Service::ALL {
        let named = texts.iter().any(|text| text.contains(service.alias()))
            || plan.env.values().any(|value| Service::of_url(value).is_some_and(|(of, _)| of == service));
        if named && !found.contains(&service) {
            found.push(service);
        }
    }
    found
}

/// The services a program at `package_dir` needs: those its manifests declare and those the
/// URLs of its example environment name.
pub fn needed(root: &Path, package_dir: &str, workspace_dir: &str, example_env: &[(String, String)]) -> Vec<Service> {
    let mut texts = Vec::new();
    let mut others = Vec::new();
    for directory in ["", package_dir, workspace_dir] {
        if let Ok(text) = std::fs::read_to_string(root.join(directory).join("Cargo.toml")) {
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
        for manifest in OTHER_MANIFESTS {
            if let Ok(text) = std::fs::read_to_string(root.join(directory).join(manifest)) {
                if !others.contains(&text) {
                    others.push(text);
                }
            }
        }
    }
    let mut found = declared(&texts);
    for service in declared_elsewhere(&others) {
        if !found.contains(&service) {
            found.push(service);
        }
    }
    for (_, value) in example_env {
        if let Some((service, _)) = Service::of_url(value) {
            if !found.contains(&service) {
                found.push(service);
            }
        }
    }
    found.sort();
    found
}

/// The program's environment with every service pointed at the sandbox's own: a value of the
/// project's example environment that is a URL of a provided service is replaced by that
/// service's URL, and the usual variable names are added where the project names none.
/// `DATABASE_URL` goes to the first relational service.
pub fn apply(services: &[Service], environment: &mut Vec<(String, String)>) {
    for (_, value) in environment.iter_mut() {
        if let Some((service, scheme)) = Service::of_url(value) {
            if services.contains(&service) {
                *value = service.url_as(&scheme);
            }
        }
    }
    // A generic spelling (`DB_HOST`) two services both set is the first one's.
    let mut written: Vec<&str> = Vec::new();
    for service in services {
        for (key, value) in service.variables() {
            if written.contains(&key) {
                continue;
            }
            written.push(key);
            match environment.iter_mut().find(|(known, _)| known == key) {
                // A provided service's own settings are the sandbox's, whatever the project's
                // example or a build agent's plan set them to (`PG_HOST=127.0.0.1`). A
                // `DATABASE_URL` of another scheme (a SQLite file) is the program's choice.
                Some((_, existing)) if key != "DATABASE_URL" => *existing = value,
                Some(_) => {}
                None => environment.push((key.to_string(), value)),
            }
        }
    }
}

/// The scheme a Python program's SQLAlchemy URL needs, when its example environment names no
/// database URL: the driver its own source writes (`postgresql+asyncpg://`), else the dialect's
/// plain name (`postgresql://`: SQLAlchemy refuses `postgres://`). A line that rewrites a plain
/// URL into a driver's (`url.replace("postgresql://", "postgresql+asyncpg://")`) says the program
/// wants the plain one. `None` for a program without SQLAlchemy.
pub fn python_database_scheme(files: &[(std::path::PathBuf, String)], service: Service) -> Option<String> {
    let dialects: &[&str] = match service {
        Service::Postgres => &["postgresql", "postgres"],
        Service::Mysql => &["mysql", "mariadb"],
        _ => return None,
    };
    let mut uses_sqlalchemy = false;
    let mut drivers: Vec<(String, usize)> = Vec::new();
    for (_, text) in files {
        uses_sqlalchemy |= text.contains("sqlalchemy") || text.contains("sqlmodel");
        for line in text.lines() {
            if line.contains("replace(") {
                continue;
            }
            for dialect in dialects {
                let mut rest = line;
                while let Some(at) = rest.find(&format!("{dialect}+")) {
                    let after = &rest[at + dialect.len() + 1..];
                    let driver: String = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if !driver.is_empty() && after[driver.len()..].starts_with("://") {
                        let scheme = format!("{}+{driver}", dialects[0]);
                        match drivers.iter_mut().find(|(known, _)| *known == scheme) {
                            Some((_, count)) => *count += 1,
                            None => drivers.push((scheme, 1)),
                        }
                    }
                    rest = &after[driver.len()..];
                }
            }
        }
    }
    if !uses_sqlalchemy {
        return None;
    }
    drivers.into_iter().max_by_key(|(_, count)| *count).map(|(scheme, _)| scheme).or_else(|| Some(dialects[0].to_string()))
}

/// The value for a variable the program said it lacks, when a provided service answers it.
pub fn value_for(services: &[Service], variable: &str) -> Option<String> {
    let upper = variable.to_ascii_uppercase();
    let wanted = if upper.contains("REDIS") {
        Some(Service::Redis)
    } else if upper.contains("MONGO") {
        Some(Service::Mongo)
    } else if upper.contains("MYSQL") || upper.contains("MARIADB") {
        Some(Service::Mysql)
    } else if upper.contains("POSTGRES") || upper.contains("PG_") || upper.starts_with("PG") {
        Some(Service::Postgres)
    } else if upper.contains("DATABASE") || upper.contains("DB_URL") || upper.ends_with("_DSN") {
        services.iter().copied().find(|service| matches!(service, Service::Postgres | Service::Mysql))
    } else {
        None
    }?;
    if !services.contains(&wanted) {
        return None;
    }
    Some(if upper.ends_with("HOST") {
        wanted.alias().to_string()
    } else if upper.ends_with("PORT") {
        wanted.port().to_string()
    } else if upper.ends_with("USER") || upper.ends_with("USERNAME") {
        USER.to_string()
    } else if upper.ends_with("PASSWORD") || upper.ends_with("PASS") {
        PASSWORD.to_string()
    } else if upper.ends_with("NAME") || upper.ends_with("_DB") || upper.ends_with("DATABASE") {
        DATABASE.to_string()
    } else {
        wanted.url()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plan_that_points_its_program_at_a_service_has_it() {
        let plan = crate::build_agent::BuildPlan {
            stack: "node-24".to_string(),
            fetch: vec!["npm ci".to_string()],
            build: Vec::new(),
            start: "node packages/server/dist/index.js".to_string(),
            env: [("REDIS_HOST".to_string(), "spector-redis".to_string()), ("DATABASE_URL".to_string(), "postgres://spector:spector-sandbox@spector-postgres:5432/spector".to_string())].into_iter().collect(),
            workdir: ".".to_string(),
            by_convention: false,
            learned: false,
        };
        assert_eq!(named_by_plan(&plan), vec![Service::Postgres, Service::Redis]);
        let none = crate::build_agent::BuildPlan { env: Default::default(), ..plan };
        assert!(named_by_plan(&none).is_empty());
    }

    #[test]
    fn other_languages_manifests_name_their_services() {
        let texts = vec![
            "{\"dependencies\": {\"express\": \"^5\", \"mongoose\": \"^8\"}}".to_string(),
            "flask==3.1.3\npsycopg2-binary==2.9.10\n".to_string(),
            "source 'https://rubygems.org'\ngem 'redis', '~> 5'\n".to_string(),
            "<PackageReference Include=\"MySql.Data\" Version=\"9\" />".to_string(),
        ];
        let found = declared_elsewhere(&texts);
        for service in [Service::Mongo, Service::Postgres, Service::Redis, Service::Mysql] {
            assert!(found.contains(&service), "{found:?}");
        }
        assert!(declared_elsewhere(&["services:\n  db:\n    image: postgres:16\n".to_string()]).contains(&Service::Postgres));
        assert!(declared_elsewhere(&["implementation 'org.postgresql:postgresql:42.7.4'".to_string()]).contains(&Service::Postgres));
        assert!(declared_elsewhere(&["pgadmin-tools==1\n{\"pgpass\": 1}".to_string()]).is_empty(), "a longer name is not the client");
        assert!(Service::Postgres.variables().iter().any(|(name, value)| *name == "PG_PASS" && value == PASSWORD));
    }

    #[test]
    fn services_are_read_from_dependencies_and_their_features() {
        let package = r#"
[package]
name = "api"
[dependencies]
axum = "0.8"
sqlx = { version = "0.8", features = ["runtime-tokio", "postgres", "uuid"] }
cache = { package = "redis", version = "0.27" }
[target.'cfg(unix)'.dependencies]
mongodb = "3"
[dev-dependencies]
mysql = "25"
"#
        .to_string();
        assert_eq!(declared(&[package]), [Service::Postgres, Service::Redis, Service::Mongo]);
        let sqlite = "[dependencies]\nsqlx = { version = \"0.8\", features = [\"sqlite\"] }\nrusqlite = \"0.32\"\n".to_string();
        assert!(declared(&[sqlite]).is_empty(), "an embedded database needs no service");
        let workspace = "[workspace]\nmembers = [\"api\"]\n[workspace.dependencies]\nsea-orm = { version = \"1\", features = [\"sqlx-mysql\"] }\n".to_string();
        let member = "[package]\nname = \"api\"\n[dependencies]\nsea-orm = { workspace = true }\n".to_string();
        assert_eq!(declared(&[member, workspace]), [Service::Mysql]);
        assert!(declared(&["not toml [".to_string()]).is_empty());
    }

    #[test]
    fn the_environment_points_at_the_sandbox_services() {
        let mut environment = vec![
            ("DATABASE_URL".to_string(), "postgres://app:secret@localhost:5432/app_dev".to_string()),
            ("CACHE".to_string(), "redis://127.0.0.1:6379".to_string()),
            ("JWT_SECRET".to_string(), "codeql-placeholder".to_string()),
        ];
        apply(&[Service::Postgres, Service::Redis], &mut environment);
        let value = |key: &str| environment.iter().find(|(known, _)| known == key).map(|(_, value)| value.clone());
        assert_eq!(value("DATABASE_URL").as_deref(), Some("postgres://spector:spector-sandbox@spector-postgres:5432/spector"));
        assert_eq!(value("CACHE").as_deref(), Some("redis://spector-redis:6379/0"));
        assert_eq!(value("REDIS_URL").as_deref(), Some("redis://spector-redis:6379/0"));
        assert_eq!(value("PGHOST").as_deref(), Some("spector-postgres"));
        assert_eq!(value("JWT_SECRET").as_deref(), Some("codeql-placeholder"));
        assert_eq!(environment.iter().filter(|(key, _)| key == "DATABASE_URL").count(), 1);

        assert_eq!(value("POSTGRES_SERVER").as_deref(), Some("spector-postgres"), "the FastAPI template's spelling");
        let mut both = vec![("DB_HOST".to_string(), "localhost".to_string())];
        apply(&[Service::Postgres, Service::Mysql], &mut both);
        assert_eq!(both.iter().find(|(key, _)| key == "DB_HOST").map(|(_, value)| value.as_str()), Some("spector-postgres"), "the first relational service's");
        assert!(both.iter().any(|(key, value)| key == "MYSQL_HOST" && value == "spector-mysql"));
        let mut only_mysql = Vec::new();
        apply(&[Service::Mysql], &mut only_mysql);
        assert!(only_mysql.iter().any(|(key, value)| key == "DATABASE_URL" && value.starts_with("mysql://")));
    }

    #[test]
    fn a_url_keeps_its_driver_when_pointed_at_the_sandbox() {
        let mut environment = vec![
            ("DATABASE_URL".to_string(), "postgresql+asyncpg://app:secret@localhost:5432/app".to_string()),
            ("SYNC_URL".to_string(), "mysql+pymysql://root@db/app".to_string()),
            ("CACHE".to_string(), "rediss://cache:6380".to_string()),
            ("SITE".to_string(), "https://example.com".to_string()),
        ];
        apply(&[Service::Postgres, Service::Mysql, Service::Redis], &mut environment);
        let value = |key: &str| environment.iter().find(|(known, _)| known == key).map(|(_, value)| value.clone()).unwrap();
        assert_eq!(value("DATABASE_URL"), "postgresql+asyncpg://spector:spector-sandbox@spector-postgres:5432/spector");
        assert!(value("SYNC_URL").starts_with("mysql+pymysql://spector:"), "{}", value("SYNC_URL"));
        assert_eq!(value("CACHE"), "redis://spector-redis:6379/0");
        assert_eq!(value("SITE"), "https://example.com");
        assert_eq!(needed(std::path::Path::new("/nonexistent"), "", "", &[("U".to_string(), "postgresql+psycopg://x@y/z".to_string())]), [Service::Postgres]);

        let file = |text: &str| vec![(std::path::PathBuf::from("app/db.py"), text.to_string())];
        let asyncpg = file("from sqlalchemy.ext.asyncio import create_async_engine\nURL = 'postgresql+asyncpg://u:p@localhost/db'\n");
        assert_eq!(python_database_scheme(&asyncpg, Service::Postgres).as_deref(), Some("postgresql+asyncpg"));
        let rewritten = file("import sqlalchemy\nurl = url.replace('postgresql://', 'postgresql+asyncpg://')\n");
        assert_eq!(python_database_scheme(&rewritten, Service::Postgres).as_deref(), Some("postgresql"));
        assert_eq!(python_database_scheme(&file("import psycopg2\n"), Service::Postgres), None);
    }

    #[test]
    fn a_missing_variable_is_answered_by_the_service_it_names() {
        let services = [Service::Postgres, Service::Redis];
        assert_eq!(value_for(&services, "DATABASE_URL"), Some(Service::Postgres.url()));
        assert_eq!(value_for(&services, "APP_DB_URL"), Some(Service::Postgres.url()));
        assert_eq!(value_for(&services, "REDIS_HOST").as_deref(), Some("spector-redis"));
        assert_eq!(value_for(&services, "POSTGRES_PASSWORD").as_deref(), Some(PASSWORD));
        assert_eq!(value_for(&services, "MONGODB_URI"), None, "a service that is not there answers nothing");
        assert_eq!(value_for(&services, "JWT_SECRET"), None);
        assert_eq!(value_for(&[], "DATABASE_URL"), None);
    }

    #[test]
    fn the_example_environment_names_a_service_the_manifest_does_not() {
        let directory = crate::util::temp_dir("rustspector-services").unwrap();
        std::fs::write(directory.join("Cargo.toml"), "[package]\nname = \"x\"\n[dependencies]\ndiesel = { version = \"2\", features = [\"r2d2\"] }\n").unwrap();
        let example = vec![("DATABASE_URL".to_string(), "postgresql://u:p@localhost/x".to_string())];
        assert_eq!(needed(&directory, "", "", &example), [Service::Postgres]);
        assert!(needed(&directory, "", "", &[]).is_empty());
        let _ = std::fs::remove_dir_all(directory);
    }
}
