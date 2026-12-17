//! The languages the adapter analyzes, and what each needs from CodeQL and the sandbox: the
//! extractor's language, the query suite, how dependencies are fetched, and how a repository is
//! recognized. The oracles, the fix proof, the review and the online controller are the same
//! for every language.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Rust,
    Go,
}

/// Directories never searched for a project's manifests.
const SKIPPED: &[&str] = &["target", "vendor", "node_modules", "third_party", "testdata", "examples", "example"];

impl Language {
    /// The language's name for CodeQL (`--language`).
    pub fn codeql(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::Go => "go",
        }
    }

    /// The security suite the bundle ships for the language, as a pack reference.
    pub fn suite(self) -> &'static str {
        match self {
            Language::Rust => "codeql/rust-queries:codeql-suites/rust-security-extended.qls",
            Language::Go => "codeql/go-queries:codeql-suites/go-security-extended.qls",
        }
    }

    /// The manifest that marks one of the language's projects.
    pub fn manifest(self) -> &'static str {
        match self {
            Language::Rust => "Cargo.toml",
            Language::Go => "go.mod",
        }
    }

    /// The language of a checkout: the one whose manifest is nearest its root (Rust when both
    /// are as near, as before Go was supported), or Rust when neither is found.
    pub fn detect(root: &Path) -> Language {
        let depth = |language: Language| manifest_depth(root, language.manifest(), 4);
        match (depth(Language::Rust), depth(Language::Go)) {
            (Some(rust), Some(go)) if go < rust => Language::Go,
            (None, Some(_)) => Language::Go,
            _ => Language::Rust,
        }
    }
}

/// How many directories below `root` the shallowest `name` is, searching at most `limit` deep.
fn manifest_depth(root: &Path, name: &str, limit: usize) -> Option<usize> {
    let mut level = vec![root.to_path_buf()];
    for depth in 0..=limit {
        let mut next = Vec::new();
        for directory in &level {
            if directory.join(name).is_file() {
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
        assert_eq!(Language::Go.suite(), "codeql/go-queries:codeql-suites/go-security-extended.qls");
        let _ = std::fs::remove_dir_all(&root);
    }
}
