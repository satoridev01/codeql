//! The languages the adapter analyzes, and what each needs from CodeQL and the sandbox: the
//! extractor's language, the query suite, how dependencies are fetched, and how a repository is
//! recognized. The oracles, the fix proof, the review and the online controller are the same
//! for every language.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Language {
    Rust,
    Go,
    Java,
    JavaScript,
    Python,
    Ruby,
    CSharp,
    /// C and C++, one language to CodeQL (`cpp`): extracted only from a build it traces.
    Cpp,
}

/// Every language, in the order a checkout's manifests are weighed (nearest first; on a tie, the
/// earlier wins: Rust and Go have the adapter's deterministic profiles).
pub const ALL: &[Language] =
    &[Language::Rust, Language::Go, Language::Java, Language::CSharp, Language::Python, Language::Ruby, Language::JavaScript, Language::Cpp];

/// Directories never searched for a project's manifests.
const SKIPPED: &[&str] = &["target", "vendor", "node_modules", "third_party", "testdata", "examples", "example"];

impl Language {
    /// The language's name for CodeQL (`--language`).
    pub fn codeql(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::Go => "go",
            Language::Java => "java",
            Language::JavaScript => "javascript",
            Language::Python => "python",
            Language::Ruby => "ruby",
            Language::CSharp => "csharp",
            Language::Cpp => "cpp",
        }
    }

    /// The security suite the bundle ships for the language, as a pack reference.
    pub fn suite(self) -> &'static str {
        match self {
            Language::Rust => "codeql/rust-queries:codeql-suites/rust-security-extended.qls",
            Language::Go => "codeql/go-queries:codeql-suites/go-security-extended.qls",
            Language::Java => "codeql/java-queries:codeql-suites/java-security-extended.qls",
            Language::JavaScript => "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
            Language::Python => "codeql/python-queries:codeql-suites/python-security-extended.qls",
            Language::Ruby => "codeql/ruby-queries:codeql-suites/ruby-security-extended.qls",
            Language::CSharp => "codeql/csharp-queries:codeql-suites/csharp-security-extended.qls",
            Language::Cpp => "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
        }
    }

    /// Queries outside the security-extended suite whose results have an oracle: classes the
    /// language's suite only has in its experimental folder (C#'s request forgery, Ruby's
    /// template and XPath injection).
    pub fn extra_queries(self) -> &'static [&'static str] {
        match self {
            Language::CSharp => &["codeql/csharp-queries:experimental/CWE-918/RequestForgery.ql"],
            Language::Ruby => &[
                "codeql/ruby-queries:experimental/template-injection/TemplateInjection.ql",
                "codeql/ruby-queries:experimental/xpath-injection/XpathInjection.ql",
            ],
            _ => &[],
        }
    }

    /// The manifests that mark one of the language's projects (a name starting with a dot is a
    /// file extension).
    pub fn manifests(self) -> &'static [&'static str] {
        match self {
            Language::Rust => &["Cargo.toml"],
            Language::Go => &["go.mod"],
            Language::Java => &["pom.xml", "build.gradle", "build.gradle.kts"],
            Language::JavaScript => &["package.json"],
            Language::Python => &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
            Language::Ruby => &["Gemfile"],
            Language::CSharp => &[".csproj", ".sln"],
            // A C or C++ project is its build system's file (a bare Makefile marks too many
            // projects of other languages).
            Language::Cpp => &["CMakeLists.txt", "meson.build", "configure.ac", "configure.in"],
        }
    }

    /// Whether CodeQL extracts the language from source without building it: the scan then
    /// needs no toolchain of the project's.
    pub fn buildless(self) -> bool {
        !matches!(self, Language::Rust | Language::Go | Language::Cpp)
    }

    /// A language by the name a person or the online pass gives it (`Rust`, `go`, `javascript` …).
    pub fn from_name(name: &str) -> Option<Language> {
        let name = name.trim().to_ascii_lowercase();
        ALL.iter().copied().find(|language| language.codeql() == name).or(match name.as_str() {
            "golang" => Some(Language::Go),
            "typescript" | "js" | "ts" => Some(Language::JavaScript),
            "c#" | "cs" => Some(Language::CSharp),
            "kotlin" => Some(Language::Java),
            "c" | "c++" | "cxx" | "cc" => Some(Language::Cpp),
            _ => None,
        })
    }

    /// The language a source file is written in, by its extension, as a person names it.
    pub fn of_file(file: &str) -> &'static str {
        match file.rsplit('.').next().unwrap_or_default().to_ascii_lowercase().as_str() {
            "rs" => "Rust",
            "go" => "Go",
            "java" => "Java",
            "kt" | "kts" => "Kotlin",
            "js" | "mjs" | "cjs" | "jsx" => "JavaScript",
            "ts" | "mts" | "cts" | "tsx" => "TypeScript",
            "py" => "Python",
            "rb" | "erb" => "Ruby",
            "cs" | "cshtml" | "razor" => "C#",
            "php" => "PHP",
            "c" | "h" => "C",
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" => "C++",
            _ => "the program's language",
        }
    }

    /// The language of a checkout: the one whose manifest is nearest its root (Rust when both
    /// are as near, as before Go was supported), or Rust when neither is found.
    pub fn detect(root: &Path) -> Language {
        ALL.iter()
            .filter_map(|language| {
                let depth = language.manifests().iter().filter_map(|name| manifest_depth(root, name, 4)).min()?;
                Some((depth, ALL.iter().position(|known| known == language).unwrap_or(0), *language))
            })
            .min()
            .map(|(_, _, language)| language)
            .unwrap_or(Language::Rust)
    }
}

/// How many directories below `root` the shallowest `name` is, searching at most `limit` deep.
fn manifest_depth(root: &Path, name: &str, limit: usize) -> Option<usize> {
    let mut level = vec![root.to_path_buf()];
    for depth in 0..=limit {
        let mut next = Vec::new();
        for directory in &level {
            let present = if name.starts_with('.') {
                std::fs::read_dir(directory).into_iter().flatten().flatten().any(|entry| entry.file_name().to_string_lossy().ends_with(name))
            } else {
                directory.join(name).is_file()
            };
            if present {
                return Some(depth);
            }
            for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) && !file_name.starts_with('.') && !SKIPPED.contains(&file_name.as_str()) {
                    next.push(entry.path());
                }
            }
        }
        level = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_checkout_is_the_language_of_its_shallowest_manifest() {
        let root = crate::util::temp_dir("spector-language").unwrap();
        std::fs::create_dir_all(root.join("server")).unwrap();
        std::fs::write(root.join("server/go.mod"), "module example.com/app\n").unwrap();
        assert_eq!(Language::detect(&root), Language::Go);
        std::fs::create_dir_all(root.join("tools/helper")).unwrap();
        std::fs::write(root.join("tools/helper/Cargo.toml"), "[package]\n").unwrap();
        assert_eq!(Language::detect(&root), Language::Go, "a deeper Cargo.toml does not make it Rust");
        std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        assert_eq!(Language::detect(&root), Language::Rust);
        let java = crate::util::temp_dir("spector-language-java").unwrap();
        std::fs::write(java.join("pom.xml"), "<project/>").unwrap();
        std::fs::create_dir_all(java.join("frontend")).unwrap();
        std::fs::write(java.join("frontend/package.json"), "{}").unwrap();
        assert_eq!(Language::detect(&java), Language::Java, "the shallowest manifest decides");
        assert!(Language::Java.buildless() && !Language::Go.buildless());
        let _ = std::fs::remove_dir_all(&java);
        assert_eq!(Language::Go.suite(), "codeql/go-queries:codeql-suites/go-security-extended.qls");
        // C and C++: the build system's file; a JavaScript project's own CMakeLists deeper down
        // does not make it C++.
        let native = crate::util::temp_dir("spector-language-cpp").unwrap();
        std::fs::write(native.join("CMakeLists.txt"), "project(dicom CXX)\n").unwrap();
        assert_eq!(Language::detect(&native), Language::Cpp);
        assert!(!Language::Cpp.buildless());
        assert_eq!((Language::Cpp.codeql(), Language::from_name("C++"), Language::of_file("src/a.cpp")), ("cpp", Some(Language::Cpp), "C++"));
        std::fs::write(native.join("package.json"), "{}").unwrap();
        assert_eq!(Language::detect(&native), Language::JavaScript, "as shallow: the earlier language wins");
        let _ = std::fs::remove_dir_all(&native);
        let _ = std::fs::remove_dir_all(&root);
    }
}
